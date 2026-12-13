#include <stdint.h>
#include <string.h>

#include <openssl/sha.h>

#include "conf.h"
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
