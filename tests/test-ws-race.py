#!/usr/bin/env python3

import socket
import sys
import threading
import time

import testlib

#
# WebSocket handshake racing with a stream of RTCM position packets (type 1006)
# at high rate: such packets can reach a new subscriber while its upgrade reply
# is being written. A client must never see stream data before the 101 reply,
# and then must only receive whole binary frames.
# Also: clients leaving in the middle of the handshake or of the stream.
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

packet = testlib.rtcm_frame(1006, 27)
stop = False

def source_thread():
  s = testlib.open_source((HOST, PORT), "TEST1")
  while not stop:
    try:
      s.sendall(packet * 5)
    except OSError:
      break
    time.sleep(.001)
  s.close()

thr = threading.Thread(target=source_thread, daemon=True)
thr.start()
time.sleep(.3)

nframes = 0
for i in range(300):
  c = testlib.WSClient((HOST, WSPORT)).connect()
  mode = i % 4
  if mode == 0:
    # Leave right after sending the request
    req = (b"GET /TEST1 HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
      b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
    c.send_raw(req)
    c.close()
    continue
  if mode == 1:
    # Leave in the middle of the request
    c.send_raw(b"GET /TEST1 HTTP/1.1\r\nHost: x\r\nUpgrade: websoc")
    c.close()
    continue
  r = c.request("/TEST1")
  check(r == 101, "upgrade status %s" % r)
  if r != 101:
    c.close()
    continue
  n = 3 if mode == 2 else 1
  for j in range(n):
    f = c.recv_frame()
    if f is None:
      check(False, "no frame")
      break
    nframes += 1
    check(f[0] == 2 and f[1] == packet, "bad frame %r" % (f,))
  if mode == 3:
    # Leave in the middle of a frame stream: reset the connection
    c.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b'\x01\x00\x00\x00\x00\x00\x00\x00')
  c.close()

stop = True
thr.join(5)
check(nframes > 150, "frames received: %d" % nframes)

# The caster is still alive and serves a clean client
source = testlib.open_source((HOST, PORT), "TEST1")
c = testlib.WSClient((HOST, WSPORT)).connect()
check(c.request("/TEST1") == 101, "upgrade after the race")
source.sendall(packet)
f = c.recv_frame()
check(f == (2, packet), "frame after the race")
c.close()
source.close()

print()
sys.exit(err)
