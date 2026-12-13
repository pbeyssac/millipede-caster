#include <stddef.h>

#include <event2/buffer.h>
#include "conf.h"
#include "caster.h"
#include "packet.h"
#include "ntrip_common.h"
#include "ntripws.h"

struct packet *packet_new(size_t len_raw) {
	assert(len_raw <= UINT32_MAX);
	struct packet *this = (struct packet *)malloc(sizeof(struct packet) + len_raw);
	if (this == NULL)
		return NULL;
	this->datalen = len_raw;
	ntripws_packet_header(this->wshdr, len_raw);
	REFCNT_INIT(this);
	this->rtcm_state = PACKET_RAW;
	return this;
}

/*
 * Create packet with a copy of a null-terminated string.
 */
struct packet *packet_new_from_string(const char *s) {
	size_t len = strlen(s);
	struct packet *p = packet_new(len);
	if (p == NULL)
		return NULL;
	/* Don't store the final '\0' since we know the length */
	memcpy(p->data, s, len);
	return p;
}

/*
 * Packet freeing callback
 */
static void raw_free_callback(const void *data, size_t datalen, void *extra) {
	struct packet *packet = (struct packet *)extra;
	packet_decref(packet);
}

/*
 * Send a packet to a WebSocket client, as a binary frame.
 *
 * The frame header was prepared by packet_new() right before the payload:
 * header and payload are contiguous and sent without copy, as a single buffer.
 *
 * Required lock: ntrip_state
 */
static int packet_send_ws(struct packet *packet, struct ntrip_state *st, time_t t) {
	/* No packet before the upgrade reply is sent, nor after a Close frame */
	if (atomic_load_explicit(&st->ws, memory_order_acquire) != WS_OPEN)
		return 0;

	/* Frame header too large to be prepared in the packet: not sent */
	size_t hlen = ntripws_header_len(packet->datalen);
	if (hlen == 0)
		return 0;

	packet_incref(packet);
	const unsigned char *frame = (const unsigned char *)packet + offsetof(struct packet, data) - hlen;
	if (evbuffer_add_reference(bufferevent_get_output(st->bev), frame, hlen + packet->datalen, raw_free_callback, packet) < 0) {
		packet_decref(packet);
		ntrip_log(st, LOG_CRIT, "evbuffer_add_reference failed");
		return -1;
	}
	atomic_store(&st->last_send, time(NULL));
	st->sent_bytes += hlen + packet->datalen;
	return 0;
}

/*
 * Send a packet
 * Required lock: ntrip_state
 */
int packet_send(struct packet *packet, struct ntrip_state *st, time_t t) {
	if (atomic_load_explicit(&st->ws, memory_order_acquire) != WS_NONE)
		return packet_send_ws(packet, st, t);
	packet_incref(packet);
	if (evbuffer_add_reference(bufferevent_get_output(st->bev), packet->data, packet->datalen, raw_free_callback, packet) < 0) {
		packet_decref(packet);
		ntrip_log(st, LOG_CRIT, "evbuffer_add_reference failed");
		return -1;
	}
	atomic_store(&st->last_send, time(NULL));
	st->sent_bytes += packet->datalen;
	return 0;
}
