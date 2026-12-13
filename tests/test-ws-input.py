#!/usr/bin/env python3

import os
import socket
import struct
import sys
import time

import testlib

#
# Frames sent by a WebSocket client: GGA messages (with the NEAR base),
# ping, close, malformed or unsupported frames.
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

def gga(lat, lon):
  """NMEA GGA sentence with checksum, lat/lon in decimal degrees (north, east)"""
  def dm(v, width):
    d = int(v)
    return "%0*d%09.6f" % (width, d, (v-d)*60)
  body = "GNGGA,172829.20,%s,N,%s,E,5,12,0.68,158.545,M,47.390,M,1.2,0000" % (dm(lat, 2), dm(lon, 3))
  c = 0
  for ch in body:
    c ^= ord(ch)
  return "$%s*%02X" % (body, c)

def ws(path="/TEST1", timeout=30):
  c = testlib.WSClient((HOST, WSPORT), timeout=timeout).connect()
  if c.request(path) != 101:
    raise Exception("upgrade failed on %s" % path)
  return c

def closed_with(c, code, what):
  got = c.expect_close()
  check(got == code, "%s: close code %s instead of %s" % (what, got, code))
  c.close()

# C63 (45.77 N, 3.1 E) and C43 (45.043 N, 3.893 E) feed the NEAR base V.
# An initial RTCM 1006 packet unlocks the sources for NEAR.
source63 = testlib.SourceStream((HOST, PORT), "C63", "test1:testpw!", 20000, start_packet=testlib.rtcm_1006, packet_delay=.1)
source63.start()
source43 = testlib.SourceStream((HOST, PORT), "C43", "test1:testpw!", 20000, start_packet=testlib.rtcm_1006, packet_delay=.1)
source43.start()
source = testlib.SourceStream((HOST, PORT), "TEST1", "test1:testpw!", 20000, packet_delay=.1)
source.start()

# GGA as text, with or without end of line, or as a binary message: the nearest base is chosen.
for what, lat, lon, expected, send in [
    ("text", 45.77, 3.1, b"C63", lambda c, s: c.send_text(s)),
    ("text CRLF", 45.77, 3.1, b"C63", lambda c, s: c.send_text(s + "\r\n")),
    ("text LF", 45.043, 3.893, b"C43", lambda c, s: c.send_text(s + "\n")),
    ("binary", 45.043, 3.893, b"C43", lambda c, s: c.send_frame(2, s.encode('ascii')))]:
  c = ws("/V")
  send(c, gga(lat, lon))
  ok = 0
  for i in range(30):
    f = c.recv_frame()
    if f is None:
      break
    if f[0] == 2 and f[1].startswith(expected + b" "):
      ok += 1
      if ok >= 3:
        break
  check(ok >= 3, "GGA %s: base %s not received (%d frames)" % (what, expected, ok))
  c.close()

# Invalid GGA, other text: ignored, the session goes on and a good GGA still works
c = ws("/V")
for junk in ["hello", "$GNGGA,bad*00", "{\"user\":\"test\",\"password\":\"SECRET-MARKER-1234\"}", "$GNGGA,172829.20,4546.2,N,00306.0,E,5,12,0.68,158.545,M,47.390,M,1.2,0000*00"]:
  c.send_text(junk)
c.send_text(gga(45.77, 3.1))
ok = 0
for i in range(30):
  f = c.recv_frame()
  if f is None:
    break
  if f[0] == 2 and f[1].startswith(b"C63 "):
    ok += 1
    if ok >= 2:
      break
check(ok >= 2, "stream after junk messages")
c.close()
# What the client sent must not be in the log
if os.path.exists("test-caster.log"):
  check(b"SECRET-MARKER-1234" not in open("test-caster.log", "rb").read(), "client message in the log")

# Several frames in a single write, and a frame split in single bytes
c = ws("/V")
data = b''.join(c.frame(1, gga(45.77, 3.1).encode()) for i in range(5)) + c.frame(9, b"abc")
c.send_raw(data)
pong = None
for i in range(40):
  f = c.recv_frame()
  if f is None or f[0] == 10:
    pong = f
    break
check(pong == (10, b"abc"), "pong after pipelined frames: %r" % (pong,))
for b in c.frame(9, b"split"):
  c.send_raw(bytes([b]))
  time.sleep(.01)
for i in range(40):
  f = c.recv_frame()
  if f is None or f[0] == 10:
    break
check(f == (10, b"split"), "pong after a frame sent byte per byte: %r" % (f,))
c.close()

# Ping and pong
for payload in [b"", b"a", b"x" * 125, bytes(range(100))]:
  c = ws()
  c.send_frame(9, payload)
  f = None
  for i in range(40):
    f = c.recv_frame()
    if f is None or f[0] == 10:
      break
  check(f == (10, payload), "pong for a %d bytes ping: %r" % (len(payload), f))
  # An unsolicited pong is ignored
  c.send_frame(10, b"hello")
  c.send_frame(9, b"after")
  for i in range(40):
    f = c.recv_frame()
    if f is None or f[0] == 10:
      break
  check(f == (10, b"after"), "after unsolicited pong: %r" % (f,))
  c.close()

# Close: the reply carries the code only, the connection is then closed by the server
for what, payload, expected in [
    ("empty", b"", 1000),
    ("normal with reason", struct.pack('!H', 1000) + b"bye", 1000),
    ("reason in UTF-8", struct.pack('!H', 1000) + "bye \u00e9\u20ac".encode(), 1000),
    ("reason not UTF-8", struct.pack('!H', 1000) + b"bye \xff\xfe", 1007),
    ("reason overlong UTF-8", struct.pack('!H', 1000) + b"\xc0\x80", 1007),
    ("going away", struct.pack('!H', 1001), 1001),
    ("application code", struct.pack('!H', 3000), 3000),
    ("one byte", b"\x03", 1002)] + [
    ("invalid code %d" % n, struct.pack('!H', n), 1002) for n in (0, 999, 1004, 1005, 1006, 1012, 1015, 2999, 5000)]:
  c = ws()
  c.send_frame(8, payload)
  f = None
  while True:
    f = c.recv_frame()
    if f is None or f[0] == 8:
      break
  check(f is not None and f[0] == 8 and f[1] == struct.pack('!H', expected), "close %s: %r" % (what, f))
  # Nothing is sent after the Close frame, and the connection is closed
  c.sock.settimeout(30)
  rest = c.buf
  try:
    while True:
      d = c.sock.recv(4096)
      if not d:
        break
      rest += d
  except (socket.timeout, ConnectionResetError):
    check(False, "close %s: connection not closed" % what)
  check(rest == b'', "close %s: data after Close: %r" % (what, rest[:20]))
  c.close()

# Malformed or unsupported frames
long_text = b"$GNGGA," + b"0" * 600
tests = [
  ("not masked",		lambda c: c.send_frame(1, b"hello", mask=False), 1002),
  ("rsv1",		lambda c: c.send_frame(1, b"hello", rsv=4), 1002),
  ("rsv3",		lambda c: c.send_frame(1, b"hello", rsv=1), 1002),
  ("opcode 3",		lambda c: c.send_frame(3, b"hello"), 1002),
  ("opcode 11",		lambda c: c.send_frame(11, b""), 1002),
  ("fragmented ping",	lambda c: c.send_frame(9, b"hello", fin=False), 1002),
  ("control 126 bytes",	lambda c: c.send_frame(9, b"x" * 126), 1002),
  ("non minimal length",	lambda c: c.send_frame(1, b"hello", lenmode=16), 1002),
  ("fragmented text",	lambda c: c.send_frame(1, b"hello", fin=False), 1003),
  ("continuation",	lambda c: c.send_frame(0, b"hello"), 1003),
  ("513 bytes",		lambda c: c.send_frame(1, b"x" * 513), 1009),
  ("64 bits length",	lambda c: c.send_raw(b"\x81\xff\x00\x00\x00\x00\x00\x01\x00\x00" + os.urandom(4)), 1009),
  ("64 bits msb",	lambda c: c.send_raw(b"\x81\xff\x80\x00\x00\x00\x00\x00\x00\x01" + os.urandom(4)), 1002),
  ("long message",	lambda c: c.send_frame(2, long_text), 1009),
  ("control char",	lambda c: c.send_text(b"abc\x01def"), 1007),
  ("NUL",		lambda c: c.send_text(b"abc\x00def"), 1007),
  ("non ASCII",		lambda c: c.send_text("é".encode('utf-8')), 1007),
  ("high byte, binary",	lambda c: c.send_frame(2, b"\xff\xfe"), 1007),
  ("garbage after error", lambda c: c.send_raw(c.frame(1, b"x", mask=False) + os.urandom(5000)), 1002),
]
for what, action, code in tests:
  c = ws()
  action(c)
  closed_with(c, code, what)

# A 512 bytes message is accepted
c = ws()
c.send_text(b"x" * 512)
c.send_frame(9, b"ok")
for i in range(40):
  f = c.recv_frame()
  if f is None or f[0] == 10:
    break
check(f == (10, b"ok"), "512 bytes message: %r" % (f,))
c.close()

# Binary message of 512 bytes with printable ASCII
c = ws()
c.send_frame(2, b"y" * 512)
c.send_frame(9, b"ok")
for i in range(40):
  f = c.recv_frame()
  if f is None or f[0] == 10:
    break
check(f == (10, b"ok"), "512 bytes binary message: %r" % (f,))
c.close()

# A burst of pings from a client which does not read: the answers pile up (the client
# announces a tiny receive window) and the caster drops it. The mountpoint has no stream
# (a quiet source), so only pongs flow back. The step ends on a fixed deadline.
quiet = testlib.open_source((HOST, PORT), "C77")
c = testlib.WSClient((HOST, WSPORT), timeout=5)
c.rcvbuf = 2048
c.connect()
if c.request("/C77") != 101:
  raise Exception("upgrade failed on /C77")
ping = c.frame(9, b"p" * 125)
deadline = time.time() + 20
dropped = False
try:
  while time.time() < deadline:
    c.sock.sendall(ping * 100)
except (BrokenPipeError, ConnectionResetError):
  dropped = True
except socket.timeout:
  # The caster stopped reading: it is dropping us or is busy, it ends the same way
  pass
while not dropped and time.time() < deadline:
  try:
    if not c.sock.recv(65536):
      dropped = True
  except ConnectionResetError:
    dropped = True
  except socket.timeout:
    break
check(dropped, "ping burst")
c.close()
quiet.close()

# The caster still serves a good client (it can be slow to answer after the burst under valgrind)
c = ws(timeout=60)
c.send_frame(9, b"alive")
for i in range(40):
  f = c.recv_frame()
  if f is None or f[0] == 10:
    break
check(f == (10, b"alive"), "caster alive after all this: %r" % (f,))
c.close()

source63.stop()
source43.stop()
source.stop()
print()
sys.exit(err)
