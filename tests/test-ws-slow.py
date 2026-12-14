#!/usr/bin/env python3

import json
import socket
import sys
import time

import testlib

#
# A WebSocket client too slow to read is dropped for its backlog, like a NTRIP client
# (see test-backlog-close.py): the subscription goes away and the connection is closed.
#

HOST='::1'
WSPORT=2110
PORT=2111

err = 0

def nsubscribers(mountpoint):
  # Subscriber count from the caster's livesource list, None if the mountpoint is not listed
  d = testlib.admin_get(HOST, PORT, '/adm/api/v1/livesources')
  if d is None:
    return None
  ls = json.loads(d).get('LOCAL', {}).get('livesources', {}).get(mountpoint)
  return None if ls is None else ls.get('nsubscribers')

source_stream = testlib.SourceStream((HOST, PORT), "TEST1", "test1:testpw!", 20000000000000, start_delay=1, packet_delay=0.0001, packet=testlib.rtcm_frame(1077, 1029))
source_stream.start()

c = testlib.WSClient((HOST, WSPORT))
c.connect()
c.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
if c.request("/TEST1") != 101:
  print("FAIL: upgrade")
  sys.exit(1)

# Do not read: the output backs up past backlog_evbuffer and the caster drops us
end = time.time() + 60
while time.time() < end and nsubscribers("TEST1") != 0:
  time.sleep(.5)
if nsubscribers("TEST1") != 0:
  print("FAIL: the caster did not drop the backlogged WebSocket client within 60 s")
  sys.exit(1)

# The caster closed the connection: the backlog, then EOF
c.sock.settimeout(1)
t0 = time.time()
closed = False
while time.time() - t0 < 30:
  try:
    d = c.sock.recv(65536)
  except socket.timeout:
    continue
  except ConnectionResetError:
    closed = True
    break
  if not d:
    closed = True
    break
if not closed:
  print("FAIL: the dropped WebSocket client was not disconnected")
  err += 1

source_stream.stop()
print()
sys.exit(err)
