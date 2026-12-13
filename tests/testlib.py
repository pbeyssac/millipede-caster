#!/usr/bin/env python3

import base64
import json
import re
import socket
import sys
import threading
import time

# RTCM type 1006 packet to unlock sources in NEAR/V
rtcm_1006 = b"\xd3\x00\x15\x3e\xe0\x00\x03\x89\xc8\x55\xac\xd7\x80\x71\x2a\x81\xc9\x8b\x20\x8b\x7f\x54\x00\x00\x7c\x4f\x32"

#
# Source stream to server on a given mountpoint, user+password, number of samples
#
class SourceStream(object):
  def __init__(self, host, mountpoint, userpass, n, start_delay=0, packet_delay=1, packet=None, start_packet=None, post=True):
    self._stop = False
    self._ok = False
    self.host = host
    self.mountpoint = mountpoint.encode('ascii')
    self.userpass = userpass.encode('ascii').split(b':', 1)
    self.b64userpass = base64.b64encode(userpass.encode('ascii'))
    self.n = n
    self.start_delay = start_delay
    self.packet_delay = packet_delay
    self.packet = packet
    self.start_packet = start_packet
    self.post = post
    self.status = None
    self.httpreply = None
  def start(self):
    self._thr = threading.Thread(target=self._run, daemon=True, args=())
    self._thr.start()
    # Give time for the source to start
    while not self._ok and self.is_alive():
      time.sleep(.1)
    time.sleep(self.start_delay)
  def _run(self):
    ssource = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    ssource.connect(self.host)
    if self.post:
      ssource.sendall(b'POST /%s HTTP/1.1\nUser-Agent: NTRIP test\nAuthorization: Basic %s\n\n'
          % (self.mountpoint, self.b64userpass))
    else:
      ssource.sendall(b'SOURCE %s %s\nUser-Agent: NTRIP test\n\n'
          % (self.userpass[1], self.mountpoint))
    sdata = ssource.recv(10240)
    httpreply = sdata.split(b' ', 2)
    self.status = httpreply[1]
    self.httpreply = sdata.split(b'\r', 1)[0]
    self._ok = True

    if self.start_packet:
      ssource.sendall(self.start_packet)
      time.sleep(self.packet_delay)

    for i in range(self.n):
      if self._stop:
        break
      if self.packet is None:
        ssource.sendall(b'%s %d\n' % (self.mountpoint, i))
      else:
        ssource.sendall(self.packet)
      time.sleep(self.packet_delay)
    ssource.close()
  def stop(self):
    self._stop = True
  def is_alive(self):
    return self._thr.is_alive()

#
# Client stream to server on a given mountpoint: wait for n samples
#
class ClientStream(object):
  def __init__(self, host, mountpoint, n, firstline='', req=None):
    self.mountpoint = mountpoint
    self.req = req or b'GET /%s HTTP/1.1\r\nUser-Agent: NTRIP test\r\n\r\n' % self.mountpoint.encode('ascii')
    self.host = host
    self.n = n
    self.err = 0
    self.err_recv = 0
    self.firstline = firstline.encode('ascii')
    self._stop = False
    self.re_expect = None
    self.ok = 0
  def set_expect(self, re_expect):
    self.re_expect = None if re_expect is None else re.compile(re_expect.encode('ascii'))
  def start(self):
    self._thr = threading.Thread(target=self._run, daemon=True, args=())
    self._thr.start()
  def _run(self):
    sclient = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    try:
      sclient.connect(self.host)
    except ConnectionRefusedError:
      self.err += 1
      return
    sclient.sendall(self.req)

    if self.firstline:
      sclient.send(self.firstline)

    for i in range(self.n):
      if self._stop:
        break
      data = sclient.recv(10240)
      if data == b'':
        print("FAIL: unexpected stop")
        self.err += 1
        break
      if not self.re_expect:
        print(".", end='')
      elif self.re_expect.match(data):
        print(".", end='')
        self.ok += 1
      else:
        print("Got", data)
        print("X", end='')
        self.err_recv += 1
      sys.stdout.flush()
    if self.n:
      print()
    sclient.close()
  def is_alive(self):
    return self._thr.is_alive()
  def join(self, timeout):
    self._thr.join(timeout)
  def stop(self):
    self._stop = True


sourcetable = b"""CAS;castera.ntrip.eu.org;2101;NTRIP-Caster-2.0.45;INRAE;0;FRA;48.82;2.34;0.0.0.0;0;http://caster.centipede.fr/home\r
NET;CENTIPEDE-RTK;INRAE;B;N;https://centipede.fr;https://docs.centipede.fr;contact@centipede.fr;none\r
STR;TEST1;TEST1;RTCM3;1004,1005(10),1006,1008(10),1012,1019,1020,1033(10),1042,1045,1046,1077,1087,1097,1107,1127,1230;;GPS+GLO+GAL+BDS+QZS;NONE;NONE;48.824;2.344;0;0;RTKBase_U-blox_ZED-F9P,2.5.0;NONE;N;N;;\r
STR;C63;C63;RTCM3;1004,1005,1006,1008,1012,1019,1020,1033,1042,1045,1046,1077,1087,1097,1107,1127,1230;;GPS+GLO+GAL+BDS+QZS;NONE;NONE;45.77;3.1;0;0;Test 63,0;NONE;N;N;;\r
"""

class SourceServer(object):
  def __init__(self, host, mountpoint, raw_headers=''):
    self.err = 0
    self.naccept = 0
    self.host = host
    self.mountpoint = mountpoint.encode('ascii')
    self.endevent = None
    self._stop = False
    self.raw_headers = raw_headers.encode('ascii')
  def set_endevent(self, event):
    self.endevent = event;
  def start(self):
    self._thr = threading.Thread(target=self._run, daemon=False, args=())
    self._thr.start()
  def stop(self):
    self._stop = True
    time.sleep(.12)
  def _run(self):
    nr = 0

    sl = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    sl.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sl.bind(self.host)
    sl.listen(200)

    str_request = b'^GET (/.*) HTTP/1\\.[01]'
    self.re_request = re.compile(str_request)

    sl.setblocking(False)

    for i in range(1000):

      ra = None
      while ra is None:
        if self._stop:
          sl.close()
          return
        try:
          ra = sl.accept()
        except BlockingIOError:
          ra = None
        time.sleep(.1)
      (s, remote_addr) = ra

      self.naccept += 1
      print("Fake server accepted connection")
      thr = threading.Thread(target=self._handle_req, daemon=False, args=(s,))
      thr.start()

  def _handle_req(self, s):
      s.settimeout(20)
      data = b''
      d = s.recv(10240)
      try:
        while d != b'':
          data += d
          if b'\r\n\r\n' in data:
            req, rest = data.split(b'\r\n\r\n', 1)
            m = self.re_request.match(req)
            if m is None:
              print("expected", str_request, "received", req)
              self.err += 1
              print("FAIL")
              return -1
            uri = m.groups(0)[0]
            print("URI", uri)
            try:
              if uri == b'/':
                s.send(b'HTTP/1.0 200 OK\r\nConnection: close\r\n%s\r\n%s' % (self.raw_headers, sourcetable))
                if self.endevent:
                  self.endevent.wait()
                s.send(b'ENDSOURCETABLE\r\n')
              elif uri == b'/' + self.mountpoint:
                s.send(b'HTTP/1.0 200 OK\r\n%s\r\n' % self.raw_headers)
                for j in range(500):
                  s.send(b'%d\r\n' % j)
                  time.sleep(1)
            except BrokenPipeError:
              s.close()
              return 0
            s.close()
            return 0
          else:
            d = s.recv(10240)
      except socket.timeout:
        d = b''
        self.err += 1
        print("FAIL")

#
# Send an API reload command and check reply
#
def API_reload(host, port):
  s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
  s.connect((host, port))
  print("Reload")
  s.sendall(b'POST /adm/api/v1/reload HTTP/1.1\r\nContent-Length: 33\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=admin&password=%3dadminpw...')
  s.settimeout(2)
  try:
    d = s.recv(10240)
  except TimeoutError:
    return 1
  s.close()
  if not re.compile(b'^HTTP/1\\.1 200 OK\r\nServer: NTRIP Millipede Server .*\r\nDate: .*\r\nNtrip-Version: Ntrip/2\\.0\r\nContent-Length: \\d+\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{"result": 0}').match(d):
    return 1
  return 0

#
# Fake HTTP server
#
class HttpServer(object):
  def __init__(self, host, port, str_request, maxaccept, timeout=20, keepalive=False):
    self.err = 0
    self.nr = 0
    self.naccept = 0
    self.host = host
    self.port = port
    self.str_request = str_request
    self.re_request = re.compile(self.str_request)
    self.maxaccept = maxaccept
    self.timeout = timeout
    self._stop = False
    # Request bodies received, in order
    self.bodies = []
    self.replies = [
      b'HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: 4\r\n\r\nABCD',
      b'HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n',
      b'HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nAB\r\n0\r\n\r\n'
    ]
    if not keepalive:
      self.replies.append(b'HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 4\r\n\r\nABCD')
  def start(self):
    self._thr = threading.Thread(target=self.run, daemon=True, args=())
    self._thr.start()
  def stop(self):
    self._stop = True
  def is_alive(self):
    return self._thr.is_alive()
  def run(self):
    self.nr = 0
    self.naccept = 0
    sl = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    sl.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sl.bind((self.host, self.port))
    sl.listen(200)

    for i in range(self.maxaccept):
      (s, remote_addr) = sl.accept()
      self.naccept += 1
      ncurrent = 0
      print("Accepted", i+1)
      s.settimeout(self.timeout)

      data = b''
      d = s.recv(10240)
      try:
        while d != b'':
          if self._stop:
            return
          ncurrent += 1
          data += d
          if b'\r\n\r\n' in data:
            req, rest = data.split(b'\r\n\r\n', 1)
            m = self.re_request.match(req)
            if m is None:
              print("FAIL: expected", str_request, "received", req)
              self.err += 1
              length = 0
            else:
              print(req)
              print(".", end='')
              length = int(m.groups(0)[0])
            data = rest
            while len(data) < length:
              d = s.recv(10240)
              data += d
            self.bodies.append(data[:length])
            s.send(self.replies[self.nr % len(self.replies)])
            self.nr += 1
            data = b''
          d = s.recv(10240)
        if ncurrent == 0:
          print("FAIL: empty client request")
          self.err += 1
      except socket.timeout:
        d = b''
        self.err += 1
        print("FAIL: timeout")


def TestServerAlive(host, port):
  s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
  s.settimeout(.1)
  try:
    s.connect((host, port))
    s.sendall(b'GET /TEST404 HTTP/1.1\r\nUser-Agent: NTRIP test\r\nNtrip-Version: Ntrip/2.0\r\n\r\n')
  except TimeoutError:
    return 1
  except ConnectionRefusedError:
    return 1
  except ConnectionResetError:
    return 1

  try:
    data = s.recv(1000)
  except TimeoutError:
    return 1
  except ConnectionRefusedError:
    return 1
  except ConnectionResetError:
    return 1

  if not data.startswith(b'HTTP/1.1 404 Not Found'):
    return 1
  return 0

#
# One sync connection to the caster's /adm/api/v1/sync, kept open the way a node keeps it:
# the caster destroys a node's livesource table as soon as its connection closes
# (ntripsrv.c), so a test that opens a connection per update sees an empty table on the
# next one.
#
class SyncPoster(object):
  def __init__(self, host, port):
    self.s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    self.s.settimeout(5)
    self.s.connect((host, port))
    self.buf = b''

  def post(self, body, auth):
    """POST one update. Return the HTTP status, or 0 if the caster did not answer."""
    b = json.dumps(body).encode()
    try:
      self.s.sendall(b'POST /adm/api/v1/sync HTTP/1.1\r\nAuthorization: internal ' + auth
        + b'\r\nContent-Type: application/json\r\nContent-Length: '
        + str(len(b)).encode() + b'\r\n\r\n' + b)
      while b'\r\n\r\n' not in self.buf:
        d = self.s.recv(65536)
        if not d:
          return 0
        self.buf += d
      head, self.buf = self.buf.split(b'\r\n\r\n', 1)
      m = re.search(b'Content-Length: (\\d+)', head)
      n = int(m.group(1)) if m else 0
      while len(self.buf) < n:
        d = self.s.recv(65536)
        if not d:
          break
        self.buf += d
      self.buf = self.buf[n:]
      m = re.match(b'HTTP/1\\.1 (\\d+)', head)
      return int(m.group(1)) if m else 0
    except (OSError, TimeoutError):
      return 0

  def close(self):
    self.s.close()


def admin_get(host, port, uri):
  """GET an /adm endpoint on its own connection. Return the body, or None."""
  s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
  s.settimeout(5)
  try:
    s.connect((host, port))
    s.sendall(('GET %s?user=admin&password=%%3dadminpw... HTTP/1.1\r\n'
      'Content-Length: 0\r\nConnection: close\r\n\r\n' % uri).encode())
    d = b''
    while True:
      r = s.recv(65536)
      if not r:
        break
      d += r
  except (OSError, TimeoutError):
    return None
  finally:
    s.close()
  if not d.startswith(b'HTTP/1.1 200') or b'\r\n\r\n' not in d:
    return None
  return d.split(b'\r\n\r\n', 1)[1]


#
# Minimal WebSocket client (RFC 6455) for the tests, standard library only.
#
import hashlib
import os
import ssl
import struct

WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

def ws_accept(key):
  return base64.b64encode(hashlib.sha1(key + WS_GUID).digest())

class WSClient(object):
  def __init__(self, host, tls=False, timeout=30):
    self.host = host
    self.tls = tls
    self.timeout = timeout
    self.buf = b''
    self.sock = None
    self.status = None
    self.headers = {}
    self.rcvbuf = None
  def connect(self):
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.settimeout(self.timeout)
    if self.rcvbuf:
      # Before connect(), so that the window announced to the server stays small
      s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, self.rcvbuf)
    s.connect(self.host)
    if self.tls:
      ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
      ctx.check_hostname = False
      ctx.verify_mode = ssl.CERT_NONE
      s = ctx.wrap_socket(s)
    self.sock = s
    return self
  def close(self):
    if self.sock:
      try:
        self.sock.close()
      except OSError:
        pass
      self.sock = None
  def send_raw(self, data):
    self.sock.sendall(data)
  def request(self, path, key=b"dGhlIHNhbXBsZSBub25jZQ==", version=b"13", origin=None, protocols=None,
      extra=b"", upgrade=True, version_http=b"HTTP/1.1", connection=b"Upgrade"):
    """Build and send an upgrade request, read the reply headers"""
    req = b"GET %s %s\r\nHost: localhost\r\nUser-Agent: wstest\r\n" % (path.encode('ascii'), version_http)
    if upgrade:
      req += b"Upgrade: websocket\r\n"
    if connection:
      req += b"Connection: %s\r\n" % connection
    if key is not None:
      req += b"Sec-WebSocket-Key: %s\r\n" % key
    if version is not None:
      req += b"Sec-WebSocket-Version: %s\r\n" % version
    if origin:
      req += b"Origin: %s\r\n" % origin.encode('ascii')
    if protocols:
      req += b"Sec-WebSocket-Protocol: %s\r\n" % protocols.encode('ascii')
    req += extra + b"\r\n"
    return self.raw_request(req)
  def raw_request(self, req):
    self.send_raw(req)
    return self.read_reply()
  def read_reply(self):
    """Read an HTTP reply head. Returns the status code, or None if the connection was closed.
    The body (Content-Length) is stored in self.body, leftover bytes stay in self.buf"""
    while b"\r\n\r\n" not in self.buf:
      try:
        data = self.sock.recv(4096)
      except (ConnectionResetError, socket.timeout):
        data = b''
      if data == b'':
        return None
      self.buf += data
    head, self.buf = self.buf.split(b"\r\n\r\n", 1)
    lines = head.split(b"\r\n")
    self.status = int(lines[0].split(b' ')[1])
    self.headers = {}
    for l in lines[1:]:
      k, v = l.split(b':', 1)
      self.headers[k.strip().lower().decode('ascii')] = v.strip().decode('ascii')
    self.body = b''
    n = int(self.headers.get('content-length', 0))
    while len(self.buf) < n:
      data = self.sock.recv(4096)
      if data == b'':
        break
      self.buf += data
    self.body, self.buf = self.buf[:n], self.buf[n:]
    return self.status
  def handshake(self, path, **kwargs):
    """Upgrade, check the reply, return True if the connection is open"""
    r = self.request(path, **kwargs)
    return r == 101
  @staticmethod
  def frame(opcode, payload=b'', fin=True, mask=True, rsv=0, lenmode=None, maskkey=None):
    b0 = (0x80 if fin else 0) | (rsv << 4) | opcode
    n = len(payload)
    m = 0x80 if mask else 0
    if lenmode == 16 or (lenmode is None and 126 <= n < 65536):
      hdr = struct.pack('!BBH', b0, m | 126, n)
    elif lenmode == 64 or (lenmode is None and n >= 65536):
      hdr = struct.pack('!BBQ', b0, m | 127, n)
    else:
      hdr = struct.pack('!BB', b0, m | n)
    if mask:
      maskkey = maskkey or os.urandom(4)
      payload = bytes(b ^ maskkey[i % 4] for i, b in enumerate(payload))
      return hdr + maskkey + payload
    return hdr + payload
  def send_frame(self, opcode, payload=b'', **kwargs):
    self.send_raw(self.frame(opcode, payload, **kwargs))
  def send_text(self, text):
    self.send_frame(1, text.encode('ascii') if isinstance(text, str) else text)
  def _need(self, n):
    while len(self.buf) < n:
      try:
        data = self.sock.recv(65536)
      except socket.timeout:
        return False
      except (ConnectionResetError, ssl.SSLError):
        data = b''
      if data == b'':
        return False
      self.buf += data
    return True
  def recv_frame(self):
    """Return (opcode, payload), or None on EOF or timeout"""
    if not self._need(2):
      return None
    b0, b1 = self.buf[0], self.buf[1]
    n = b1 & 0x7f
    hl = 2
    if n == 126:
      if not self._need(4): return None
      n = struct.unpack('!H', self.buf[2:4])[0]
      hl = 4
    elif n == 127:
      if not self._need(10): return None
      n = struct.unpack('!Q', self.buf[2:10])[0]
      hl = 10
    if b1 & 0x80 or b0 & 0x70 or not b0 & 0x80:
      raise Exception("invalid server frame %02x %02x" % (b0, b1))
    if not self._need(hl + n):
      return None
    payload = self.buf[hl:hl+n]
    self.buf = self.buf[hl+n:]
    return (b0 & 0x0f, payload)
  def recv_data(self):
    """Next data frame, answering nothing; skips nothing. Returns (opcode, payload) or None"""
    return self.recv_frame()
  def expect_close(self, code=None):
    """Read a Close frame (code given or any), then check the TCP connection is closed.
    Returns the code, or None if no valid Close was received"""
    while True:
      f = self.recv_frame()
      if f is None:
        return None
      if f[0] == 8:
        break
      if f[0] not in (1, 2, 10):
        return None
    if len(f[1]) != 2:
      return None
    got = struct.unpack('!H', f[1])[0]
    if code is not None and got != code:
      return None
    # TCP close by the server
    self.sock.settimeout(self.timeout)
    try:
      while True:
        d = self.sock.recv(4096)
        if d == b'':
          break
    except socket.timeout:
      return None
    except (ConnectionResetError, ssl.SSLError):
      pass
    return got


def crc24q(data):
  crc = 0
  for b in data:
    crc ^= b << 16
    for _ in range(8):
      crc <<= 1
      if crc & 0x1000000:
        crc ^= 0x1864CFB
  return crc & 0xffffff

def rtcm_frame(msgtype, total_len, fill=0):
  """Build a valid RTCM3 frame of total_len bytes (6 to 1029) with the given message type"""
  plen = total_len - 6
  body = bytes([0xd3, plen >> 8, plen & 0xff])
  payload = bytearray([fill & 0xff] * plen)
  if plen >= 2:
    payload[0] = msgtype >> 4
    payload[1] = (msgtype & 15) << 4
  body += bytes(payload)
  return body + crc24q(body).to_bytes(3, 'big')

def open_source(host, mountpoint, userpass="test1:testpw!"):
  """Connect a source and return the socket once the caster accepted it"""
  # A previous source with the same name can take a while to be unregistered: retry on 409
  for attempt in range(60):
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.settimeout(30)
    s.connect(host)
    s.sendall(b'POST /%s HTTP/1.1\nUser-Agent: NTRIP test\nAuthorization: Basic %s\n\n'
      % (mountpoint.encode('ascii'), base64.b64encode(userpass.encode('ascii'))))
    data = s.recv(10240)
    if b' 200 ' in data.split(b'\r\n', 1)[0]:
      return s
    s.close()
    if b' 409 ' not in data.split(b'\r\n', 1)[0]:
      break
    time.sleep(1)
  raise Exception("source refused: %r" % data)
