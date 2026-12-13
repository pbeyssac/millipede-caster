#ifndef __PACKET_H__
#define __PACKET_H__

#include <assert.h>
#include <stddef.h>
#include <stdatomic.h>
#include <stdint.h>

#include "conf.h"
#include "refcnt.h"

struct ntrip_state;

enum packet_state {
	PACKET_RAW,
	PACKET_RTCM_UNCHECKED,
	PACKET_RTCM_CHECKED
};

/*
 * A raw packet.
 * Variable-length structure, varies according to packet size.
 */
struct packet {
	REFCNT;
	enum packet_state rtcm_state;
	uint32_t datalen;
	/*
	 * Room for the header of a WebSocket binary frame, filled by packet_new().
	 * It ends right before data[], so that the header and the payload
	 * are contiguous and sent as a single buffer: see packet_send_ws().
	 */
	unsigned char wshdr[4];
	unsigned char data[];
};

/*
 * packet_send_ws() sends the header and the payload as a single buffer, which
 * only works if the header (at most sizeof wshdr bytes) ends exactly where data[] starts.
 */
_Static_assert(sizeof(((struct packet *)0)->wshdr) == 4
    && offsetof(struct packet, data) == offsetof(struct packet, wshdr) + sizeof(((struct packet *)0)->wshdr),
    "struct packet: wshdr must be right before data");

struct caster_state;
struct packet *packet_new(size_t len_raw);
struct packet *packet_new_from_string(const char *s);
int packet_send(struct packet *packet, struct ntrip_state *st, time_t t);

static inline REFCNT_INCREF_BODY(packet_incref, struct packet);
static inline REFCNT_DECREF_BODY(packet_decref, struct packet, free);

#endif
