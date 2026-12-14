#include <stdint.h>
#include <string.h>

#include <openssl/sha.h>

#include <event2/buffer.h>
#include <event2/bufferevent.h>

#include "conf.h"
#include "caster.h"
#include "ntrip_common.h"
#include "ntripsrv.h"
#include "ntripws.h"
#include "util.h"

/* GUID appended to the client key, RFC 6455 section 1.3 */
static const char ws_guid[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/*
 * Check a Sec-WebSocket-Key value: the base64 encoding of 16 bytes,
 * i.e. 22 base64 characters followed by "==".
 */
int ntripws_key_valid(const char *key) {
	if (strlen(key) != 24 || key[22] != '=' || key[23] != '=')
		return 0;
	for (int i = 0; i < 22; i++) {
		char c = key[i];
		if (!(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '+' && c != '/')
			return 0;
	}
	/* The last character of 16 bytes only carries 2 significant bits */
	return strchr("AQgw", key[21]) != NULL;
}

/*
 * Compute the Sec-WebSocket-Accept value for a client key.
 *
 * Returns a string to be freed with strfree(), or NULL if out of memory.
 */
char *ntripws_accept_key(const char *key) {
	char buf[24+sizeof ws_guid-1];
	unsigned char digest[SHA_DIGEST_LENGTH];

	memcpy(buf, key, 24);
	memcpy(buf+24, ws_guid, sizeof ws_guid-1);
	SHA1((unsigned char *)buf, sizeof buf, digest);
	return b64encode((char *)digest, sizeof digest, 1);
}

/*
 * Look for a token in a comma-separated list, case-insensitive.
 * Used for headers like "Connection: keep-alive, Upgrade".
 */
int ntripws_token_match(const char *list, const char *token) {
	size_t len = strlen(token);
	const char *p = list;

	while (*p) {
		while (*p == ',' || *p == ' ' || *p == '\t')
			p++;
		const char *start = p;
		while (*p && *p != ',')
			p++;
		const char *end = p;
		while (end > start && (end[-1] == ' ' || end[-1] == '\t'))
			end--;
		if ((size_t)(end - start) == len && !strncasecmp(start, token, len))
			return 1;
	}
	return 0;
}

/*
 * Length of the header of a server binary frame carrying len bytes,
 * or 0 if len is too large to be sent.
 */
size_t ntripws_header_len(size_t len) {
	if (len < 126)
		return 2;
	if (len <= NTRIPWS_MAX_SEND)
		return 4;
	return 0;
}

/*
 * Prepare the header of an unmasked, unfragmented binary frame of len bytes
 * so that it ends at wshdr[4], i.e. just before the payload.
 * The header starts at &wshdr[4 - ntripws_header_len(len)].
 */
void ntripws_packet_header(unsigned char wshdr[4], size_t len) {
	if (len < 126) {
		wshdr[2] = 0x80 | NTRIPWS_OP_BINARY;
		wshdr[3] = len;
	} else if (len <= NTRIPWS_MAX_SEND) {
		wshdr[0] = 0x80 | NTRIPWS_OP_BINARY;
		wshdr[1] = 126;
		wshdr[2] = len >> 8;
		wshdr[3] = len & 0xff;
	}
}

/*
 * Parse the header of a frame received from a client.
 *
 * avail bytes are available at p. Nothing is consumed: the caller drains
 * f->hdrlen + f->len bytes once the whole frame is available.
 *
 * Returns NTRIPWS_PARSE_NEED_MORE if the header is not complete, NTRIPWS_PARSE_OK
 * if f is filled, or NTRIPWS_PARSE_ERROR with the close code to send in *close_code.
 * Violations are reported as soon as they can be detected, before the payload is read.
 */
int ntripws_parse_header(const unsigned char *p, size_t avail, struct ntripws_frame *f, unsigned short *close_code) {
	if (avail < 2)
		return NTRIPWS_PARSE_NEED_MORE;

	int fin = p[0] & 0x80;
	int opcode = p[0] & 0x0f;
	int masked = p[1] & 0x80;
	unsigned len7 = p[1] & 0x7f;
	int control = opcode & 0x8;

	*close_code = NTRIPWS_CLOSE_PROTOCOL;
	/* Reserved bits: no extension negotiated. Clients must mask their frames. */
	if ((p[0] & 0x70) || !masked)
		return NTRIPWS_PARSE_ERROR;
	if (control ? (opcode > NTRIPWS_OP_PONG) : (opcode > NTRIPWS_OP_BINARY))
		return NTRIPWS_PARSE_ERROR;
	if (control && (!fin || len7 > NTRIPWS_MAX_CONTROL))
		return NTRIPWS_PARSE_ERROR;
	/* No fragmentation of data messages */
	if (!control && (!fin || opcode == NTRIPWS_OP_CONT)) {
		*close_code = NTRIPWS_CLOSE_UNSUPPORTED;
		return NTRIPWS_PARSE_ERROR;
	}

	size_t hdrlen = 2 + 4;
	if (len7 == 126)
		hdrlen += 2;
	else if (len7 == 127)
		hdrlen += 8;
	if (avail < hdrlen)
		return NTRIPWS_PARSE_NEED_MORE;

	uint64_t len = len7;
	if (len7 == 126) {
		len = p[2] << 8 | p[3];
		/* Lengths must use the shortest encoding */
		if (len < 126)
			return NTRIPWS_PARSE_ERROR;
	} else if (len7 == 127) {
		/* The most significant bit must be 0 */
		if (p[2] & 0x80)
			return NTRIPWS_PARSE_ERROR;
		len = 0;
		for (int i = 0; i < 8; i++)
			len = len << 8 | p[2+i];
		if (len <= 65535)
			return NTRIPWS_PARSE_ERROR;
	}
	if (!control && len > NTRIPWS_MAX_MESSAGE) {
		*close_code = NTRIPWS_CLOSE_TOO_BIG;
		return NTRIPWS_PARSE_ERROR;
	}

	f->opcode = opcode;
	f->hdrlen = hdrlen;
	f->len = len;
	memcpy(f->mask, p + hdrlen - 4, 4);
	return NTRIPWS_PARSE_OK;
}

/*
 * Unmask a client payload into dst (which may be the same as src).
 */
void ntripws_unmask(char *dst, const unsigned char *src, size_t len, const unsigned char mask[4]) {
	for (size_t i = 0; i < len; i++)
		dst[i] = src[i] ^ mask[i & 3];
}

/*
 * Check that a message only contains printable ASCII (an ASCII text is
 * valid UTF-8), plus CR, LF and TAB.
 */
int ntripws_text_valid(const char *s, size_t len) {
	for (size_t i = 0; i < len; i++) {
		unsigned char c = s[i];
		if ((c < 0x20 || c > 0x7e) && c != '\r' && c != '\n' && c != '\t')
			return 0;
	}
	return 1;
}

/*
 * Check that a string is valid UTF-8 (RFC 3629): no overlong form, no surrogate,
 * nothing above U+10FFFF. Used for the reason of a Close frame.
 */
int ntripws_utf8_valid(const char *s, size_t len) {
	const unsigned char *p = (const unsigned char *)s, *end = p + len;

	while (p < end) {
		unsigned c = *p++, cp, min;
		int n;
		if (c < 0x80)
			continue;
		else if (c >= 0xc2 && c <= 0xdf) {
			n = 1; cp = c & 0x1f; min = 0x80;
		} else if (c >= 0xe0 && c <= 0xef) {
			n = 2; cp = c & 0x0f; min = 0x800;
		} else if (c >= 0xf0 && c <= 0xf4) {
			n = 3; cp = c & 0x07; min = 0x10000;
		} else
			return 0;
		if (end - p < n)
			return 0;
		while (n--) {
			if ((*p & 0xc0) != 0x80)
				return 0;
			cp = cp << 6 | (*p++ & 0x3f);
		}
		if (cp < min || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff))
			return 0;
	}
	return 1;
}

/*
 * Check a close code received from a client against the codes
 * which can be sent on the wire (RFC 6455 section 7.4).
 */
int ntripws_close_code_valid(unsigned short code) {
	return (code >= 1000 && code <= 1003)
		|| (code >= 1007 && code <= 1011)
		|| (code >= 3000 && code <= 4999);
}

/*
 * Write the header of an unmasked control frame (len <= 125)
 * and return its length.
 */
size_t ntripws_control_header(unsigned char *hdr, enum ntripws_opcode opcode, size_t len) {
	hdr[0] = 0x80 | opcode;
	hdr[1] = len;
	return 2;
}

/*
 * Handle a request header on a websocket listener.
 *
 * Returns 1 if the header was consumed, 0 if the caller should handle it as usual.
 * Headers are only recorded here: the request is checked by ntripws_request()
 * once all headers are known.
 *
 * Required lock: ntrip_state
 */
int ntripws_header(struct ntrip_state *st, struct config *config, const char *key, const char *value) {
	if (!strcasecmp(key, "upgrade")) {
		if (ntripws_token_match(value, "websocket"))
			st->ws_flags |= NTRIPWS_UPGRADE;
	} else if (!strcasecmp(key, "connection")) {
		/* Not consumed: the keep-alive token is handled by the caller. */
		if (ntripws_token_match(value, "upgrade"))
			st->ws_flags |= NTRIPWS_CONN_UPGRADE;
	} else if (!strcasecmp(key, "sec-websocket-key")) {
		if (st->ws_key != NULL) {
			st->ws_flags |= NTRIPWS_BAD_REQUEST;
			return 1;
		}
		st->ws_key = mystrdup(value);
		if (st->ws_key == NULL)
			st->ws_flags |= NTRIPWS_BAD_REQUEST;
		return 1;
	} else if (!strcasecmp(key, "sec-websocket-version")) {
		if (st->ws_flags & NTRIPWS_SAW_VERSION)
			st->ws_flags |= NTRIPWS_BAD_REQUEST;
		st->ws_flags |= NTRIPWS_SAW_VERSION;
		if (!strcmp(value, "13"))
			st->ws_flags |= NTRIPWS_VERSION13;
		return 1;
	} else if (!strcasecmp(key, "sec-websocket-protocol")) {
		if (ntripws_token_match(value, "ntrip"))
			st->ws_flags |= NTRIPWS_PROTO_NTRIP;
		return 1;
	} else if (!strcasecmp(key, "origin")) {
		if (config->websocket_allowed_origins_count) {
			int found = 0;
			for (int i = 0; i < config->websocket_allowed_origins_count && !found; i++)
				found = !strcasecmp(value, config->websocket_allowed_origins[i]);
			if (!found)
				st->ws_flags |= NTRIPWS_ORIGIN_BAD;
		}
		return 1;
	}
	return 0;
}

/*
 * Check a request received on a websocket listener, once all headers are known.
 *
 * A websocket listener only serves the sourcetable (GET /) and WebSocket
 * streams (GET /mountpoint with an upgrade request). Everything else is refused
 * so that the /adm section, web roots and sources are not reachable from web pages.
 *
 * Returns 0 if the request can be processed, or the HTTP status code of the error reply.
 * When a stream upgrade is acceptable, the session is moved to the WS_HANDSHAKE state.
 *
 * Required lock: ntrip_state
 */
int ntripws_request(struct ntrip_state *st, struct evkeyvalq *opt_headers) {
	const char *method = st->http_args[0];
	const char *path = st->http_args[1];

	if (strcmp(method, "GET")) {
		evhttp_add_header(opt_headers, "Allow", "GET");
		return 405;
	}
	if (path == NULL || path[0] != '/')
		return 400;
	if (!strcmp(path, "/"))
		/* Sourcetable, as usual. */
		return 0;
	if (!strncmp(path, "/adm/", 5))
		return 404;

	if (!(st->ws_flags & NTRIPWS_UPGRADE)) {
		evhttp_add_header(opt_headers, "Upgrade", "websocket");
		evhttp_add_header(opt_headers, "Sec-WebSocket-Version", "13");
		return 426;
	}
	if ((st->ws_flags & NTRIPWS_BAD_REQUEST) || !(st->ws_flags & NTRIPWS_CONN_UPGRADE)
	    || strcmp(st->http_args[2], "HTTP/1.1")
	    || st->chunk_state != CHUNK_NONE || st->content_length)
		return 400;
	if (!(st->ws_flags & NTRIPWS_SAW_VERSION))
		return 400;
	if (!(st->ws_flags & NTRIPWS_VERSION13)) {
		evhttp_add_header(opt_headers, "Sec-WebSocket-Version", "13");
		return 426;
	}
	if (st->ws_key == NULL || !ntripws_key_valid(st->ws_key))
		return 400;
	if (st->ws_flags & NTRIPWS_ORIGIN_BAD) {
		ntrip_log(st, LOG_NOTICE, "WebSocket origin refused");
		return 403;
	}

	/*
	 * Not NTRIP1: an unknown mountpoint is an error, not a sourcetable.
	 * Packets are not sent until the reply is written.
	 */
	st->client_version = 2;
	atomic_store(&st->ws, WS_HANDSHAKE);
	return 0;
}

/*
 * Send the reply to a WebSocket upgrade request, and open the stream.
 *
 * Returns 0, or -1 if out of memory.
 *
 * Required lock: ntrip_state
 */
int ntripws_send_handshake(struct ntrip_state *st, struct evbuffer *output) {
	char *accept = ntripws_accept_key(st->ws_key);
	if (accept == NULL)
		return -1;

	int len = evbuffer_add_printf(output, "HTTP/1.1 101 Switching Protocols\r\n%s"
		"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n%s\r\n",
		server_headers, accept,
		(st->ws_flags & NTRIPWS_PROTO_NTRIP) ? "Sec-WebSocket-Protocol: ntrip\r\n" : "");
	strfree(accept);
	if (len < 0)
		return -1;
	st->sent_bytes += len;
	strfree(st->ws_key);
	st->ws_key = NULL;
	ntrip_log(st, LOG_INFO, "WebSocket upgrade");
	atomic_store_explicit(&st->ws, WS_OPEN, memory_order_release);
	return 0;
}

/*
 * Send a Close frame (code only, no reason) and close the connection once the output
 * is flushed (see ntripsrv_writecb()): the client is not waited for.
 *
 * Whatever the client sends after that is ignored. The short read timeout only
 * bounds how long a client which doesn't read can keep us waiting for the output to drain.
 *
 * (not counted in sent_bytes, which is updated without lock by packet_send())
 *
 * Required lock: ntrip_state
 */
static void ntripws_close(struct ntrip_state *st, unsigned short code) {
	unsigned char frame[4];
	struct timeval read_timeout = { 5, 0 };
	struct timeval write_timeout = { st->config->ntripsrv_default_write_timeout, 0 };

	ntrip_log(st, LOG_INFO, "WebSocket close, code %d", code);
	ntripws_control_header(frame, NTRIPWS_OP_CLOSE, 2);
	frame[2] = code >> 8;
	frame[3] = code & 0xff;
	if (evbuffer_add(bufferevent_get_output(st->bev), frame, sizeof frame) < 0) {
		ntrip_set_state(st, NTRIP_FORCE_CLOSE);
		return;
	}
	atomic_store_explicit(&st->ws, WS_CLOSING, memory_order_release);
	bufferevent_set_timeouts(st->bev, &read_timeout, &write_timeout);
	ntrip_set_state(st, NTRIP_WAIT_CLOSE);
}

/*
 * Process the frames received from a WebSocket client.
 *
 * A frame is only processed once it is entirely in the input buffer, which is why
 * no parsing state needs to be kept: the header is checked as soon as it is
 * complete, so the input buffer never holds more than a header and NTRIPWS_MAX_MESSAGE bytes
 * of an incomplete frame.
 *
 * Messages are GGA sentences; anything else is ignored, as for a regular NTRIP client.
 *
 * Required lock: ntrip_state
 */
void ntripws_input(struct ntrip_state *st) {
	struct evbuffer *input = st->input;
	struct evbuffer *output = bufferevent_get_output(st->bev);
	struct ntripws_frame f;
	char msg[NTRIPWS_MAX_MESSAGE+1];
	unsigned short code;
	size_t avail;

	while (atomic_load_explicit(&st->ws, memory_order_acquire) == WS_OPEN && (avail = evbuffer_get_length(input)) > 0) {
		const unsigned char *p = evbuffer_pullup(input, avail < NTRIPWS_MAX_HEADER ? avail : NTRIPWS_MAX_HEADER);
		if (p == NULL) {
			ntripws_close(st, NTRIPWS_CLOSE_INTERNAL);
			break;
		}
		int r = ntripws_parse_header(p, avail, &f, &code);
		if (r == NTRIPWS_PARSE_ERROR) {
			ntripws_close(st, code);
			break;
		}
		if (r == NTRIPWS_PARSE_NEED_MORE || avail < f.hdrlen + f.len)
			break;

		p = evbuffer_pullup(input, f.hdrlen + f.len);
		if (p == NULL) {
			ntripws_close(st, NTRIPWS_CLOSE_INTERNAL);
			break;
		}
		ntripws_unmask(msg, p + f.hdrlen, f.len, f.mask);
		msg[f.len] = '\0';
		st->received_bytes += f.hdrlen + f.len;

		/*
		 * Don't answer, and don't wait to be asked twice, if the client doesn't read:
		 * the replies would accumulate in the output buffer.
		 */
		if (evbuffer_get_length(output) > st->config->backlog_evbuffer) {
			ntrip_log(st, LOG_NOTICE, "WebSocket client not reading, dropping");
			ntrip_set_state(st, NTRIP_FORCE_CLOSE);
			break;
		}

		switch (f.opcode) {
		case NTRIPWS_OP_TEXT:
		case NTRIPWS_OP_BINARY:
			if (!ntripws_text_valid(msg, f.len)) {
				ntripws_close(st, NTRIPWS_CLOSE_BAD_DATA);
				return;
			}
			/* Drop the end of line, if any */
			size_t msglen = f.len;
			while (msglen > 0 && (msg[msglen-1] == '\r' || msg[msglen-1] == '\n'))
				msg[--msglen] = '\0';
			/* Never log what the client sent: it may be anything. */
			if (ntripsrv_handle_gga(st, msg) < 0)
				ntrip_log(st, LOG_DEBUG, "BAD GGA, %zu bytes", msglen);
			break;
		case NTRIPWS_OP_PING: {
			unsigned char pong[2 + NTRIPWS_MAX_CONTROL];
			size_t hlen = ntripws_control_header(pong, NTRIPWS_OP_PONG, f.len);
			memcpy(pong + hlen, msg, f.len);
			if (evbuffer_add(output, pong, hlen + f.len) < 0) {
				ntripws_close(st, NTRIPWS_CLOSE_INTERNAL);
				return;
			}
			break;
		}
		case NTRIPWS_OP_PONG:
			break;
		case NTRIPWS_OP_CLOSE:
			if (f.len == 0)
				code = NTRIPWS_CLOSE_NORMAL;
			else if (f.len == 1)
				code = NTRIPWS_CLOSE_PROTOCOL;
			else {
				code = (unsigned char)msg[0] << 8 | (unsigned char)msg[1];
				/* The reason, if any, is not sent back, but it must be UTF-8 (RFC 6455 section 5.5.1) */
				if (!ntripws_close_code_valid(code))
					code = NTRIPWS_CLOSE_PROTOCOL;
				else if (f.len > 2 && !ntripws_utf8_valid(msg + 2, f.len - 2))
					code = NTRIPWS_CLOSE_BAD_DATA;
			}
			ntripws_close(st, code);
			return;
		}
		evbuffer_drain(input, f.hdrlen + f.len);
	}
}
