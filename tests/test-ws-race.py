#!/usr/bin/env python3

import socket
import sys
import threading
import time

import testlib

#
# Stress test: WebSocket handshakes and disconnections while a source streams RTCM
# position packets (type 1006, the only ones a new subscriber can receive before
# its first position packet). A client must see the 101 reply first, and then only
# whole binary frames; clients leaving in the middle of the handshake, of a frame or
# with a reset must not disturb the caster.
#
# This test does not prove the absence of a race between the subscription and the
# upgrade reply: with the current code the subscription takes the session lock, which
# is held by the handler writing the reply, so that window cannot be hit from outside.
# The guard in packet_send_ws() (nothing is sent before WS_OPEN) is checked
# deterministically by test_packet_send_ws() in caster/tests.c.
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

source_ready = threading.Event()

def source_thread():
  s = testlib.open_source((HOST, PORT), "TEST1")
  source_ready.set()
  while not stop:
    try:
      s.sendall(packet * 2)
    except OSError:
      break
    time.sleep(.005)
  s.close()

thr = threading.Thread(target=source_thread, daemon=True)
thr.start()
source_ready.wait(60)
time.sleep(.3)

nframes = 0
for i in range(120):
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
      # Dropped, e.g. for its backlog if the caster is too slow (valgrind): not what is tested here
      break
    nframes += 1
    check(f[0] == 2 and f[1] == packet, "bad frame %r" % (f,))
  if mode == 3:
    # Leave in the middle of a frame stream: reset the connection
    c.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b'\x01\x00\x00\x00\x00\x00\x00\x00')
  c.close()

stop = True
thr.join(5)
check(nframes > 60, "frames received: %d" % nframes)

# The caster is still alive and serves a clean client
source = testlib.open_source((HOST, PORT), "C77")
c = testlib.WSClient((HOST, WSPORT)).connect()
check(c.request("/C77") == 101, "upgrade after the race")
# The subscription completes shortly after the upgrade reply (it is a job): send until one frame arrives
c.sock.settimeout(2)
f = None
for i in range(30):
  source.sendall(packet)
  f = c.recv_frame()
  if f is not None:
    break
check(f == (2, packet), "frame after the race")
c.close()
source.close()

print()
sys.exit(err)
