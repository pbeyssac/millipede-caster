Millipede 0.8.2
===============


Millipede is a high-performance NTRIP caster written in C for the [Centipede-RTK](https://github.com/CentipedeRTK) project, a network of [RTK](https://en.wikipedia.org/wiki/Real-time_kinematic_positioning) bases based in France (see https://centipede-rtk.org).


Millipede uses libevent2 for minimal memory footprint.

It can easily handle tens of thousands of NTRIP sessions on a minimal server.

Currently runs on FreeBSD and Linux.

Features:
 * "Virtual" "near" base algorithm which picks the nearest base from the source table
 * High performance
 * Low memory footprint
 * Supports IPv6 and IPv4
 * NTRIP proxy to fetch from an external caster
 * TLS/SSL server and client support
 * "blocklist" with quotas per IP prefix
 * On-demand stream subscription
 * "wildcard" base configuration to allow unregistered sources to send hidden streams
 * GELF/Graylog export with bulk mode
 * JSON API for remote administration and monitoring
 * API tool `mapi`
 * Multi-threaded mode
 * WebSocket NTRIP clients (`ws://` and `wss://`), for web applications

The current version requires:
 * libcyaml
 * libevent2
 * json-c >= 0.16
 * openssl >= 3.0.15

Dependencies
============

FreeBSD: `sudo pkg install libevent libcyaml json-c`

Debian: `sudo apt install libcyaml-dev libevent-dev libjson-c-dev libssl-dev`

Building
========

FreeBSD: `cd caster; make clean depend all`

Debian: `cd caster; make clean all`

Installation (FreeBSD)
======================

As root:
1. Create a `caster` user: `pw useradd -n caster -d /nonexistent -s /bin/nologin`
2. `cd caster; make install`
3. Create configuration files in (default) `/usr/local/etc/millipede/`,
   samples in `sample-config/`.
	* `caster.yaml` main configuration file
	* `sourcetable.dat` our local sourcetable
	* `source.auth` authentication of sources from our sourcetable
	* `host.auth` authentication as a client to other hosts
4. `mkdir /var/log/millipede && chown caster /var/log/millipede`
5. `install -m 0755 sample-config/caster.sh /usr/local/etc/rc.d/caster`
6. `sysrc caster_enable=YES`


Running
=======

`service caster start`, or start the `/usr/local/sbin/caster` binary.

Documentation
=============

There are 4 main functions the caster can fulfill simultaneously, configured from `caster.yaml`.

## Regular NTRIP caster

Configure `sourcetable.dat` for the local sources, `source.auth` for their authentication, and the `listen` section for the IP addresses to listen on.

## NTRIP proxy

Configure the `proxy` section with a reference caster.

The local caster will fetch the sourcetable from the reference caster at `table_refresh_delay` (in seconds) intervals, and announce it merged with its own sourcetable.

Sources will be fetched and served to clients on-demand from the reference caster.

## "NEAR" base

(Previously known as the "V" base)

Should be declared in the local sourcetable (see default config) with its "virtual" field (12th field) set to "1".

When a NTRIP client connects to this base and announces its location through $G*GGA NMEA lines, the caster will serve it the nearest base from its general sourcetable (local + proxy), switching over time when the client moves.

## WebSocket clients

A web application cannot open a raw NTRIP connection. A listener configured with `websocket: true` lets it receive a mountpoint stream directly, using the WebSocket protocol ([RFC 6455](https://www.rfc-editor.org/rfc/rfc6455)). Combined with `tls: true`, the listener serves `wss://`.

```yaml
listen:
  - port:		2102
    ip:			::0
    websocket:		true
```

A page served from `https://` can only open `wss://` connections: use a TLS listener, or a TLS-terminating proxy in front of the caster.

The listener is meant for web pages and only serves:
 * `GET /`: the sourcetable, as plain HTTP (a web page of another origin can't read it, as the caster doesn't send CORS headers),
 * `GET /<mountpoint>` with a WebSocket upgrade request.

Other requests are refused: `/adm/` (404), `POST` and `SOURCE` (405), and anything else without an `Upgrade` header (426). Web roots are not served. Use a regular listener for NTRIP clients and sources.

A client connects to `ws://host:2102/MOUNTPOINT` (the `ntrip` subprotocol is accepted but not required). `examples/websocket-client.html` is a minimal client.

 * **Stream**: every RTCM packet is sent as one binary message, without delay or buffering: the application doesn't need to reassemble packets. Slow clients are dropped like regular NTRIP clients, when their output queue exceeds `backlog_evbuffer` (the data the operating system already accepted for the socket doesn't count). A client which sends ping messages without reading the answers is dropped the same way. When the source goes away the connection is closed without a Close message.
 * **Position**: for "NEAR" mountpoints, send the NMEA GGA sentences as text messages (one sentence per message, the end of line is optional).
 * **Authentication**: like regular NTRIP clients, WebSocket clients are not authenticated. An `Authorization` header is ignored, and so is any message which is not a GGA sentence.
 * **Origin**: `websocket_allowed_origins` is an optional list of accepted `Origin` header values (`https://app.example.com`, with scheme and port). Other origins get a 403 reply. Clients that don't send an `Origin` header (non-browser clients) are accepted. `Origin: null`, sent by some browsers for local files and sandboxed pages, is not in the list and is refused too when the list is not empty. This only is a convenience filter: it doesn't protect anything against non-browser clients.
 * **Limits**: messages sent by clients are limited to 512 bytes (text, or binary with printable ASCII only), control frames to 125. The connection is closed with code 1002 (protocol error: unmasked frame, unknown opcode...), 1003 (fragmented message), 1007 (message with other characters than printable ASCII) or 1009 (message too big). Fragmented messages, compression (permessage-deflate) and other extensions are not supported. The server never sends pings: use `idle_max_delay` and your own application timeouts.
 * **Connection**: the usual limits apply (quotas by IP address, `http_header_max_size`, timeouts). The handshake is only bounded by the usual read (inactivity) timeout: put a TLS proxy with handshake timeouts in front of a public listener.

Example, in a web page:

```javascript
var ws = new WebSocket("wss://caster.example.com:2443/NEAR", "ntrip");
ws.binaryType = "arraybuffer";
ws.onopen = function() { ws.send("$GNGGA,172829.20,4546.2000000,N,00306.0000000,E,5,12,0.68,158.545,M,47.390,M,1.2,0000*66"); };
ws.onmessage = function(e) { /* e.data is one RTCM packet, starting with 0xD3 */ };
```
