#!/usr/bin/env python3

import socket
import sys
import time

import testlib

#
# Connections which don't complete their WebSocket request: silent connections and
# partial requests are closed by the read timeout (ntripsrv_default_read_timeout, 10 s
# in caster10.yaml), as for a regular NTRIP port; a request sent very slowly, byte by byte,
# but regularly, is served (the timeout is an inactivity timeout); an oversized header
# is refused.
#

HOST='::1'
WSPORT=2110
PORT=2111
READ_TIMEOUT = 10

err = 0

def check(cond, what):
  global err
  if not cond:
    print("FAIL:", what)
    err += 1

REQ = (b"GET /C77 HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
  b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")

def connect():
  s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
  s.settimeout(1)
  s.connect((HOST, WSPORT))
  return s

def wait_closed(s, limit):
  """Seconds until the server closes the connection, or None after limit seconds"""
  t0 = time.time()
  while time.time() - t0 < limit:
    try:
      if not s.recv(4096):
        return time.time() - t0
    except socket.timeout:
      continue
    except ConnectionResetError:
      return time.time() - t0
  return None

source = testlib.open_source((HOST, PORT), "C77")

# Silent connection, and partial requests (stopping at the end of a line, then in the middle of one)
for what, data in [("silent", b""), ("partial request", REQ[:60]), ("partial line", REQ[:20])]:
  s = connect()
  if data:
    s.sendall(data)
  t = wait_closed(s, 3 * READ_TIMEOUT + 20)
  check(t is not None, "%s: connection still open after %d s" % (what, 3 * READ_TIMEOUT + 20))
  check(t is None or t >= READ_TIMEOUT - 1, "%s: closed too early (%.1f s)" % (what, t or 0))
  s.close()

# A slow but steady client: one byte every 10 ms, over 2 KB of headers, so that the request takes
# longer than the read timeout without any pause approaching it: it is served.
extra = b"".join(b"X-Pad-%03d: %s\r\n" % (i, b"a" * 20) for i in range(60))
slow_req = REQ[:-2] + extra + b"\r\n"
s = connect()
t0 = time.time()
for b in slow_req:
  s.sendall(bytes([b]))
  time.sleep(.01)
dt = time.time() - t0
buf = b""
s.settimeout(30)
while b"\r\n\r\n" not in buf:
  d = s.recv(4096)
  if not d:
    break
  buf += d
check(buf.startswith(b"HTTP/1.1 101 "), "slow request: %r" % buf[:40])
check(dt > 0.5, "slow request sent too fast (%.1f s)" % dt)
s.close()

# Oversized header (http_header_max_size, 8192 by default): refused, connection closed
s = connect()
s.settimeout(30)
try:
  s.sendall(REQ[:-2] + b"X-Big: " + b"a" * 20000 + b"\r\n\r\n")
except (BrokenPipeError, ConnectionResetError):
  pass
buf = b""
try:
  while True:
    d = s.recv(4096)
    if not d:
      break
    buf += d
except (ConnectionResetError, socket.timeout):
  pass
check(not buf.startswith(b"HTTP/1.1 101 "), "oversized header accepted: %r" % buf[:40])
check(buf == b"" or buf.startswith(b"HTTP/1.1 431 ") or buf.startswith(b"HTTP/1.1 400 "), "oversized header reply: %r" % buf[:40])
s.close()

source.close()
print()
sys.exit(err)
