#!/usr/bin/env python3

import os
import sys
import time

import testlib

#
# Configuration reload: the websocket flag of a listener and the allowed origins
# follow the configuration, existing WebSocket sessions are not affected.
#

HOST='::1'
WSPORT=2113
PORT=2114

err = 0

def check(cond, what):
  global err
  if not cond:
    print("FAIL:", what)
    err += 1

orig = open('testconfig/caster11a.yaml', 'r').read()

def reload_config(content):
  os.unlink('testconfig/caster11.yaml')
  with open('testconfig/caster11.yaml', 'w') as out:
    out.write(content)
  check(testlib.API_reload(HOST, PORT) == 0, "reload")
  time.sleep(.5)

def upgrade(origin=None):
  c = testlib.WSClient((HOST, WSPORT)).connect()
  r = c.request("/TEST1", origin=origin)
  return c, r

os.umask(0o333)

source = testlib.SourceStream((HOST, PORT), "TEST1", "test1:testpw!", 2000, packet_delay=.1)
source.start()

c1, r = upgrade("https://a.example")
check(r == 101, "initial upgrade %s" % r)
c, r = upgrade("https://b.example")
check(r == 403, "origin refused %s" % r)
c.close()

# New origins list
reload_config(orig.replace("https://a.example", "https://b.example"))
c, r = upgrade("https://b.example")
check(r == 101, "new origin accepted %s" % r)
c.close()
c, r = upgrade("https://a.example")
check(r == 403, "old origin refused %s" % r)
c.close()

# No origin list: everything is accepted
reload_config(orig.replace("websocket_allowed_origins:\n  - https://a.example\n", ""))
c, r = upgrade("https://whatever.example")
check(r == 101, "no origin list %s" % r)
c.close()

# websocket: false on the same listener: not an upgrade anymore, but a regular NTRIP port
reload_config(orig.replace("websocket:		true", "websocket:		false"))
c, r = upgrade()
check(r == 200 and 'sec-websocket-accept' not in c.headers, "websocket disabled %s" % r)
c.close()

# The session opened before is still served
f = c1.recv_frame()
check(f is not None and f[0] == 2, "existing session after reload")
c1.send_frame(9, b"still here")
f = c1.recv_frame()
while f is not None and f[0] != 10:
  f = c1.recv_frame()
check(f == (10, b"still here"), "existing session answers pings")
c1.close()

# And enabled again
reload_config(orig)
c, r = upgrade("https://a.example")
check(r == 101, "websocket enabled again %s" % r)
c.close()

source.stop()
print()
sys.exit(err)
