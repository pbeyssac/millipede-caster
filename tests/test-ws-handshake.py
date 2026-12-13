#!/usr/bin/env python3

import socket
import sys

import testlib

#
# WebSocket handshake: accepted and refused requests on a websocket listener,
# and unchanged behavior on a regular NTRIP listener.
#

HOST='::1'
WSPORT=2110
PORT=2111

err = 0

def check(cond, what):
  global err
  if not cond:
    print("FAIL:", what)
    err += 1

def ws():
  return testlib.WSClient((HOST, WSPORT)).connect()

source_stream = testlib.SourceStream((HOST, PORT), "TEST1", "test1:testpw!", 2000)
source_stream.start()

# Example from RFC 6455 section 1.3
c = ws()
r = c.request("/TEST1")
check(r == 101, "upgrade status %s" % r)
check(c.headers.get('sec-websocket-accept') == 's3pPLMBiTxaQ9kYGzzhZRbK+xOo=', "accept key")
check(c.headers.get('upgrade', '').lower() == 'websocket', "Upgrade header")
check('upgrade' in c.headers.get('connection', '').lower(), "Connection header")
check('sec-websocket-protocol' not in c.headers, "no subprotocol unless requested")
check('content-type' not in c.headers and 'cache-control' not in c.headers, "no stream headers in 101")
c.close()

# Another key
key = b"x3JJHMbDL1EzLkh9GBhXDw=="
c = ws()
check(c.request("/TEST1", key=key) == 101 and c.headers.get('sec-websocket-accept').encode() == testlib.ws_accept(key), "second key")
c.close()

# Subprotocol requested
c = ws()
check(c.request("/TEST1", protocols="foo, ntrip") == 101 and c.headers.get('sec-websocket-protocol') == 'ntrip', "ntrip subprotocol")
c.close()
c = ws()
check(c.request("/TEST1", protocols="foo") == 101 and 'sec-websocket-protocol' not in c.headers, "unknown subprotocol")
c.close()

# Header names are case-insensitive, Connection can be a list, Authorization is accepted and ignored
c = ws()
r = c.request("/TEST1", connection=b"keep-alive, UPGRADE", extra=b"authorization: Basic dGVzdDp0ZXN0\r\nupgrade: WebSocket\r\n")
check(r == 101, "connection list, authorization %s" % r)
c.close()

# Content-Type after the key must not disturb the handshake
c = ws()
r = c.request("/TEST1", extra=b"Content-Type: 123456789012345678901234\r\n")
check(r == 101 and c.headers.get('sec-websocket-accept') == 's3pPLMBiTxaQ9kYGzzhZRbK+xOo=', "content-type")
c.close()

# Origins
for origin, expected in [(None, 101), ("https://allowed.example", 101), ("HTTP://LOCALHOST:8080", 101),
    ("https://evil.example", 403), ("null", 403), ("https://allowed.example:443", 403)]:
  c = ws()
  r = c.request("/TEST1", origin=origin)
  check(r == expected, "origin %s: %s instead of %s" % (origin, r, expected))
  c.close()

# Errors
tests = [
  ("unknown mountpoint",	dict(path="/NOPE"), 404),
  ("no upgrade",		dict(path="/TEST1", upgrade=False, connection=None, key=None, version=None), 426),
  ("version 8",		dict(path="/TEST1", version=b"8"), 426),
  ("no version",	dict(path="/TEST1", version=None), 400),
  ("no key",		dict(path="/TEST1", key=None), 400),
  ("short key",		dict(path="/TEST1", key=b"dGhlIHNhbXBsZQ=="), 400),
  ("bad key",		dict(path="/TEST1", key=b"dGhlIHNhbXBsZSBub25jZR=="), 400),
  ("no Connection",	dict(path="/TEST1", connection=None), 400),
  ("Connection: close",	dict(path="/TEST1", connection=b"close"), 400),
  ("HTTP/1.0",		dict(path="/TEST1", version_http=b"HTTP/1.0"), 400),
  ("duplicate key",	dict(path="/TEST1", extra=b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"), 400),
  ("duplicate version",	dict(path="/TEST1", extra=b"Sec-WebSocket-Version: 13\r\n"), 400),
  ("chunked",		dict(path="/TEST1", extra=b"Transfer-Encoding: chunked\r\n"), 400),
  ("content-length",	dict(path="/TEST1", extra=b"Content-Length: 5\r\n"), 400),
  # NTRIP1 user agent: no sourcetable for an unknown mountpoint, even with keep-alive
  ("ntrip1 unknown",	dict(path="/NOPE", extra=b"User-Agent: NTRIP test\r\nConnection: keep-alive\r\n"), 404),
  ("webroot",		dict(path="/example-well-known/test.txt", upgrade=False, connection=None), 426),
  ("adm",		dict(path="/adm/api/v1/net"), 404),
]
for what, kwargs, expected in tests:
  c = ws()
  path = kwargs.pop('path')
  r = c.request(path, **kwargs)
  check(r == expected, "%s: %s instead of %s" % (what, r, expected))
  if expected == 426:
    check(c.headers.get('sec-websocket-version') == '13', "%s: version header" % what)
  # the connection is closed after an error
  c.sock.settimeout(30)
  try:
    check(c.sock.recv(100) == b'', "%s: connection closed" % what)
  except (socket.timeout, ConnectionResetError):
    check(False, "%s: connection not closed" % what)
  c.close()

# Other methods
for method, expected in [(b"POST /TEST1 HTTP/1.1\r\nAuthorization: Basic dGVzdDE6dGVzdHB3IQ==\r\n\r\n", 405),
    (b"SOURCE testpw! /TEST2\r\n\r\n", 405),
    (b"POST /adm/api/v1/net HTTP/1.1\r\nContent-Length: 0\r\n\r\n", 405),
    (b"DELETE /TEST1 HTTP/1.1\r\n\r\n", 405)]:
  c = ws()
  r = c.raw_request(method)
  check(r == expected, "%s: %s instead of %s" % (method[:20], r, expected))
  check(r != 405 or c.headers.get('allow') == 'GET', "Allow header")
  c.close()

# The sourcetable stays available in plain HTTP, with or without upgrade headers
for kwargs in [dict(upgrade=False, connection=None, key=None, version=None), dict()]:
  c = ws()
  r = c.request("/", **kwargs)
  check(r == 200 and b"STR;TEST1;" in c.body, "sourcetable %s" % r)
  c.close()

# The same request on a regular NTRIP listener is not an upgrade
c = testlib.WSClient((HOST, PORT)).connect()
r = c.request("/TEST1")
check(r == 200 and 'sec-websocket-accept' not in c.headers, "no upgrade on a regular port: %s" % r)
c.close()

source_stream.stop()
print()
sys.exit(err)
