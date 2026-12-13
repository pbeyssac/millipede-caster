#!/usr/bin/env python3

import os
import socket
import ssl
import sys
import time

import testlib

#
# Configuration reload: TLS can be enabled and disabled on an existing listener.
# Port 2115 is plain, then TLS, then plain, then TLS again, with the same address
# so that the listener is recycled and not recreated.
#

HOST='::1'
TLSPORT=2115
PORT=2116

err = 0

def check(cond, what):
  global err
  if not cond:
    print("FAIL:", what)
    err += 1

orig = open('testconfig/caster12a.yaml', 'r').read()
tls_conf = orig.replace("  - port:		2115\n    ip:			::1\n",
	"  - port:		2115\n    ip:			::1\n    tls:		true\n"
	"    tls_full_certificate_chain:	../tmp/tls-cert.pem\n    tls_private_key:	../tmp/tls-key.pem\n")
assert tls_conf != orig

def reload_config(content):
  os.unlink('testconfig/caster12.yaml')
  with open('testconfig/caster12.yaml', 'w') as out:
    out.write(content)
  check(testlib.API_reload(HOST, PORT) == 0, "reload")
  time.sleep(.5)

REQ = b"GET / HTTP/1.1\r\nHost: localhost\r\nUser-Agent: NTRIP test\r\nNtrip-Version: Ntrip/2.0\r\nConnection: close\r\n\r\n"

def get(tls):
  """Returns the first bytes of the reply, or None if the connection failed"""
  s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
  s.settimeout(5)
  try:
    s.connect((HOST, TLSPORT))
    if tls:
      ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
      ctx.check_hostname = False
      ctx.verify_mode = ssl.CERT_NONE
      s = ctx.wrap_socket(s)
    s.sendall(REQ)
    d = s.recv(100)
  except (ssl.SSLError, OSError):
    return None
  finally:
    s.close()
  return d

def ok(d):
  return d is not None and d.startswith(b"HTTP/1.1 200")

os.umask(0o333)

check(ok(get(False)) and get(True) is None, "initial: plain listener")

# Plain -> TLS (was ignored: the listener stayed in clear text)
reload_config(tls_conf)
check(ok(get(True)), "TLS enabled by reload")
check(not ok(get(False)), "no clear text on a TLS listener")

# TLS -> TLS (certificates are loaded again)
reload_config(tls_conf)
check(ok(get(True)), "TLS kept by reload")

# TLS -> plain
reload_config(orig)
check(ok(get(False)), "TLS disabled by reload")
check(get(True) is None, "no TLS on a plain listener")

# Plain -> TLS again, after the TLS context was released
reload_config(tls_conf)
check(ok(get(True)), "TLS enabled again by reload")

print()
sys.exit(err)
