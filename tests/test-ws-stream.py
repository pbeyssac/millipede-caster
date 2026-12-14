#!/usr/bin/env python3

import socket
import sys
import time

import testlib

#
# WebSocket stream: RTCM packets are received as binary frames, one frame
# per packet, whatever the packet size (2-byte and 4-byte frame headers).
# A regular NTRIP client on the same mountpoint receives the raw stream.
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

source = testlib.open_source((HOST, PORT), "TEST1")

# WebSocket clients, one of them requesting the ntrip subprotocol
clients = []
for protocols in [None, "ntrip", None]:
  c = testlib.WSClient((HOST, WSPORT)).connect()
  check(c.request("/TEST1", protocols=protocols) == 101, "upgrade")
  clients.append(c)

# Regular NTRIP client
ntrip = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
ntrip.settimeout(30)
ntrip.connect((HOST, PORT))
ntrip.sendall(b"GET /TEST1 HTTP/1.1\r\nUser-Agent: NTRIP test\r\n\r\n")
reply = b''
while b"\r\n\r\n" not in reply:
  reply += ntrip.recv(1000)
reply, ntrip_data = reply.split(b"\r\n\r\n", 1)
check(reply.startswith(b"ICY 200") or b" 200 " in reply, "NTRIP client reply")

# Packets: sizes around the 125/126 bytes limit of the frame header, and the maximal RTCM size
packets = [testlib.rtcm_frame(1005, n, i) for i, n in enumerate([6, 19, 125, 126, 127, 300, 1029])]
packets.append(testlib.rtcm_frame(1077, 1029, 7))
packets.append(b"not RTCM\n")
packets.append(testlib.rtcm_frame(1005, 125, 9))

for p in packets:
  source.sendall(p)
  time.sleep(.05)

for n, c in enumerate(clients):
  for i, p in enumerate(packets):
    f = c.recv_frame()
    if f is None:
      check(False, "client %d: packet %d not received" % (n, i))
      break
    check(f[0] == 2, "client %d packet %d: opcode %d" % (n, i, f[0]))
    check(f[1] == p, "client %d packet %d: bad payload (%d bytes instead of %d)" % (n, i, len(f[1]), len(p)))

# The NTRIP client sees the unmodified stream
expected = b''.join(packets)
while len(ntrip_data) < len(expected):
  d = ntrip.recv(10000)
  if not d:
    break
  ntrip_data += d
check(ntrip_data == expected, "NTRIP stream altered: %d bytes instead of %d" % (len(ntrip_data), len(expected)))

# Closing the source closes the WebSocket clients
source.close()
for n, c in enumerate(clients):
  c.sock.settimeout(30)
  check(c.recv_frame() is None, "client %d not closed" % n)
  c.close()
ntrip.close()

print()
sys.exit(err)
