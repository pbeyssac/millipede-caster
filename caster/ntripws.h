#ifndef __NTRIPWS_H__
#define __NTRIPWS_H__

#include <stddef.h>

#include <event2/http.h>

/*
 * WebSocket (RFC 6455) support for NTRIP clients.
 */

/* Largest message (text or binary) accepted from a client */
#define NTRIPWS_MAX_MESSAGE	512
/* Largest control frame payload, as per RFC 6455 section 5.5 */
#define NTRIPWS_MAX_CONTROL	125
/* Largest client frame header: 2 + 8 (64-bit length) + 4 (mask) */
#define NTRIPWS_MAX_HEADER	14
/* Largest payload we send in a binary frame */
#define NTRIPWS_MAX_SEND	65535

enum ntripws_opcode {
	NTRIPWS_OP_CONT = 0x0,
	NTRIPWS_OP_TEXT = 0x1,
	NTRIPWS_OP_BINARY = 0x2,
	NTRIPWS_OP_CLOSE = 0x8,
	NTRIPWS_OP_PING = 0x9,
	NTRIPWS_OP_PONG = 0xa
};

/* Close status codes (RFC 6455 section 7.4.1) */
#define NTRIPWS_CLOSE_NORMAL		1000
#define NTRIPWS_CLOSE_PROTOCOL		1002
#define NTRIPWS_CLOSE_UNSUPPORTED	1003
#define NTRIPWS_CLOSE_BAD_DATA		1007
#define NTRIPWS_CLOSE_TOO_BIG		1009
#define NTRIPWS_CLOSE_INTERNAL		1011

/* Flags in ntrip_state.ws_flags */
#define NTRIPWS_LISTENER	0x01	// session accepted on a websocket listener
#define NTRIPWS_UPGRADE		0x02	// Upgrade: websocket received
#define NTRIPWS_CONN_UPGRADE	0x04	// "upgrade" token in the Connection: header
#define NTRIPWS_VERSION13	0x08	// Sec-WebSocket-Version: 13
#define NTRIPWS_SAW_VERSION	0x10	// Sec-WebSocket-Version received
#define NTRIPWS_PROTO_NTRIP	0x20	// "ntrip" requested in Sec-WebSocket-Protocol
#define NTRIPWS_BAD_REQUEST	0x40	// duplicate or invalid handshake header
#define NTRIPWS_ORIGIN_BAD	0x80	// Origin: header not in the allowed list

/*
 * Decoded header of a frame received from a client.
 */
struct ntripws_frame {
	unsigned char opcode;
	size_t hdrlen;			// header length, including the mask
	size_t len;			// payload length
	unsigned char mask[4];
};

enum ntripws_parse_result {
	NTRIPWS_PARSE_ERROR = -1,	// protocol violation, *close_code is set
	NTRIPWS_PARSE_NEED_MORE = 0,	// header not complete
	NTRIPWS_PARSE_OK = 1
};

int ntripws_key_valid(const char *key);
char *ntripws_accept_key(const char *key);
int ntripws_token_match(const char *list, const char *token);
void ntripws_packet_header(unsigned char wshdr[4], size_t len);
size_t ntripws_header_len(size_t len);
int ntripws_parse_header(const unsigned char *p, size_t avail, struct ntripws_frame *f, unsigned short *close_code);
void ntripws_unmask(char *dst, const unsigned char *src, size_t len, const unsigned char mask[4]);
int ntripws_text_valid(const char *s, size_t len);
int ntripws_utf8_valid(const char *s, size_t len);
int ntripws_close_code_valid(unsigned short code);
size_t ntripws_control_header(unsigned char *hdr, enum ntripws_opcode opcode, size_t len);


struct ntrip_state;
struct config;
struct evbuffer;

int ntripws_header(struct ntrip_state *st, struct config *config, const char *key, const char *value);
int ntripws_request(struct ntrip_state *st, struct evkeyvalq *opt_headers);
int ntripws_send_handshake(struct ntrip_state *st, struct evbuffer *output);
void ntripws_input(struct ntrip_state *st);

#endif
