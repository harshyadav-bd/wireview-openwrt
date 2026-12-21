#!/usr/bin/env python3
"""HTTPS mock of the DuckDNS, Cloudflare v4 and checkip.amazonaws.com APIs.

Purpose
-------
The QEMU tests run the real, unmodified OpenWrt ``ddns-scripts`` updater with
certificate checks on. A hosts override in the router VM points the providers'
real hostnames at a QEMU ``guestfwd`` address that lands on this mock on the
host, and the mock's throwaway test CA is added to the VM's trust store. The
mock answers what the real services answer to what the real updater sends.

Hostnames served (HTTPS only, routed by the ``Host`` header)
-----------------------------------------------------------
``www.duckdns.org``
    ``GET /update?domains=D&token=T&ip=IP`` -> ``200``, body ``OK`` or ``KO``
    (no newline, no Content-Type, exactly as the real service). ``OK`` needs
    the configured token and every comma-separated name in ``domains`` to be
    the configured subdomain, bare or with ``.duckdns.org``; a non-empty
    ``ip`` must be IPv4. An empty or missing ``ip`` registers ``public_ip``
    (the real service uses the caller's address).
``api.cloudflare.com`` (prefix ``/client/v4``), the calls
``update_cloudflare_com_v4.sh`` makes on 24.10 and 25.12:
    ``GET  /zones?name=Z``                     list zones (exact name match)
    ``GET  /zones/{zid}/dns_records?name=N&type=A``  list records (filters)
    ``GET  /zones/{zid}/dns_records/{rid}``    one record (25.12 only uses it)
    ``PATCH /zones/{zid}/dns_records/{rid}``   body ``{"content":"IP"}``
    Authentication, as the real API answers (probed 2026-12-21):
    no ``Authorization`` header -> 403, codes 9106/9107; a bearer token not
    matching ``[A-Za-z0-9_-]{40,80}`` -> 400, code 6003 with chain 6111;
    a well-formed but wrong token -> 403, code 9109 "Invalid access token".
    JSON is compact (no spaces) and every result object starts with ``id``,
    because the 24.10 script extracts ids with ``grep -o '"id":\\s*"...'``
    and takes the first match. A record that does not exist is simply absent
    from the list (``"result":[]``), which the script reports as
    "Could not detect 'record id'" without sending an update.
``checkip.amazonaws.com``
    ``GET /`` -> ``200 text/plain;charset=UTF-8``, body ``<public_ip>\\n``.

Anything else (unknown host, path or method) gets a plain ``404``. Requests
with ``Transfer-Encoding`` get ``501``, a bad ``Content-Length`` ``400``, a
body over ``MAX_BODY_BYTES`` ``413`` (up to 1 MiB of it is read and dropped
first so the client sees the answer), a read timeout ``408``. Every one of
these, and every protocol error the standard library rejects (for example a
request line over 64 KiB -> 414), is recorded.

Limits: request line and each header line 64 KiB and at most 100 headers
(``http.server``), body 64 KiB, 10 s socket timeout for the TLS handshake and
every read, one request per connection. Only ``127.0.0.1`` is bound.

Configuration (``MockConfig``)
------------------------------
``public_ip``, ``duckdns_domain`` (subdomain only), ``duckdns_token``,
``cloudflare_zone``, ``cloudflare_token`` (must be 40-80 chars of
``[A-Za-z0-9_-]`` or the real API could never accept it) and
``cloudflare_records`` (A records that exist before the run; the updater only
patches existing records). Applying a configuration rebuilds the Cloudflare
store with fresh 32-hex ids and forgets the DuckDNS address; the request log
is kept.

Control API (plain HTTP, 127.0.0.1 only, separate port)
-------------------------------------------------------
``GET /config``      current ``ConfigJson``
``PUT /config``      replace it with a full ``ConfigJson`` (200 + new config,
                     400 + ``{"error": ...}`` if invalid)
``GET /requests``    list of ``RequestRecord``, oldest first (up to 10000)
``DELETE /requests`` clear the log (204)
``GET /state``       ``StateJson``: DuckDNS address, Cloudflare zone and
                     records with ids and contents, TLS handshake failures
The ``Host`` header must be ``127.0.0.1:<port>`` or ``localhost:<port>``.
Request records contain the tokens the clients sent (the tests need them);
nothing else the mock writes does.

TLS and the CA
--------------
At start a throwaway CA and one server certificate (SAN: the three hostnames,
valid 30 days from now) are created with the system ``openssl`` (OpenSSL 3+
or LibreSSL) in the directory the caller passes in: ``ca.crt``, ``ca.key``,
``server.crt``, ``server.key``, ``openssl.cnf``. Keys are written mode 600
and never leave that directory. Copy ``ca.crt`` into the VM: ``curl`` (used
for Cloudflare, and for DuckDNS whenever curl is installed) reads only the
bundle ``/etc/ssl/certs/ca-certificates.crt``; ``uclient-fetch`` reads
``/etc/ssl/certs/*.crt``. Append it to the first and copy it to the second.
The VM clock must lie inside the certificate's validity.

Usage
-----
In process::

    from mock_ddns import CloudflareRecordSeed, MockConfig, MockDdns
    config = MockConfig(public_ip="203.0.113.7", duckdns_domain="wgtest")
    with MockDdns(Path("/tmp/x/certs"), config) as mock:
        print(mock.https_port, mock.control_port, mock.ca_cert_path)
        ...                                   # run the VM scenario
        hits = [r for r in mock.requests() if r["route"] == "duckdns.update"]
        mock.configure(MockConfig(cloudflare_records=()))   # missing record

As a process (port 0 picks free ports; one JSON line on stdout when ready,
SIGTERM or SIGINT stops it)::

    python3 tests/mock_ddns.py --cert-dir /tmp/x/certs [--port 8443]
        [--control-port 8080] [--config cfg.json]
    -> {"https_port": 8443, "control_port": 8080, "ca_cert": "/tmp/x/certs/ca.crt"}

    client = MockControlClient(8080)
    client.configure(MockConfig(duckdns_token="aaaa-bbbb"))
    client.requests(); client.clear_requests(); client.state()

QEMU: ``-netdev user,...,guestfwd=tcp:10.0.2.100:443-tcp:127.0.0.1:<https_port>``
and in the VM's ``/etc/hosts``: ``10.0.2.100 www.duckdns.org
api.cloudflare.com checkip.amazonaws.com``.

Manual check: ``curl --cacert <dir>/ca.crt --resolve
www.duckdns.org:<port>:127.0.0.1 "https://www.duckdns.org:<port>/update?..."``.
"""

from __future__ import annotations

import argparse
import collections
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from email.message import Message
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import FrameType, TracebackType
from typing import Literal, NotRequired, TypedDict, cast

DUCKDNS_HOST = "www.duckdns.org"
CLOUDFLARE_HOST = "api.cloudflare.com"
CHECKIP_HOST = "checkip.amazonaws.com"
SERVED_HOSTS = (DUCKDNS_HOST, CLOUDFLARE_HOST, CHECKIP_HOST)

LISTEN_ADDRESS = "127.0.0.1"
MAX_BODY_BYTES = 64 * 1024
MAX_DISCARD_BYTES = 1024 * 1024
MAX_QUERY_FIELDS = 100
SOCKET_TIMEOUT_SECONDS = 10.0
MAX_RECORDED_REQUESTS = 10_000
MAX_RECORDED_TLS_ERRORS = 1_000
CERT_VALIDITY_DAYS = 30
OPENSSL_TIMEOUT_SECONDS = 60.0

_CF_PREFIX = "/client/v4"
_CF_TOKEN_FORMAT = re.compile(r"[A-Za-z0-9_-]{40,80}")
_DUCKDNS_TOKEN_FORMAT = re.compile(r"[A-Za-z0-9-]{1,100}")
_DUCKDNS_SUBDOMAIN_FORMAT = re.compile(r"[a-z0-9-]{1,63}")
_HOSTNAME_FORMAT = re.compile(r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")
_CONTENT_LENGTH_FORMAT = re.compile(r"[0-9]{1,10}")
_CF_RECORDS_PATH = re.compile(r"/client/v4/zones/([^/]+)/dns_records")
_CF_RECORD_PATH = re.compile(r"/client/v4/zones/([^/]+)/dns_records/([^/]+)")

Route = Literal[
    "duckdns.update",
    "cloudflare.list_zones",
    "cloudflare.list_dns_records",
    "cloudflare.get_dns_record",
    "cloudflare.patch_dns_record",
    "checkip",
    "not_found",
    "rejected",
    "protocol_error",
]


# --------------------------------------------------------------------------
# JSON shapes
# --------------------------------------------------------------------------


class RecordSeedJson(TypedDict):
    """One pre-existing Cloudflare A record in ``ConfigJson``."""

    name: str
    content: str


class ConfigJson(TypedDict):
    """Body of ``GET``/``PUT /config``; all keys are required on ``PUT``."""

    public_ip: str
    duckdns_domain: str
    duckdns_token: str
    cloudflare_zone: str
    cloudflare_token: str
    cloudflare_records: list[RecordSeedJson]


class RequestRecord(TypedDict):
    """One HTTPS request as received, with the mock's answer.

    ``headers`` has lower-cased names (repeated headers joined with ", ").
    ``target`` is the raw request-target; ``path`` and ``query`` are parsed
    from it (``query`` is empty when parsing failed). ``body`` is the body
    decoded as UTF-8 with replacement characters. ``route`` names the
    handler that answered.
    """

    seq: int
    time: float
    client: str
    method: str
    host: str
    target: str
    path: str
    query: dict[str, list[str]]
    headers: dict[str, str]
    body: str
    status: int
    route: Route


class CfErrorJson(TypedDict):
    """A Cloudflare API error or message object."""

    code: int
    message: str
    error_chain: NotRequired[list[CfErrorJson]]


class CfAccountJson(TypedDict):
    """The ``account`` member of a zone."""

    id: str
    name: str


class CfZoneJson(TypedDict):
    """A zone as ``GET /zones`` lists it (subset of the real fields)."""

    id: str
    name: str
    status: str
    paused: bool
    type: str
    development_mode: int
    name_servers: list[str]
    account: CfAccountJson


class CfRecordJson(TypedDict):
    """A DNS record as the real API returns it."""

    id: str
    name: str
    type: str
    content: str
    proxiable: bool
    proxied: bool
    ttl: int
    settings: dict[str, str]
    meta: dict[str, str]
    comment: str | None
    tags: list[str]
    created_on: str
    modified_on: str


class CfResultInfoJson(TypedDict):
    """Pagination block of list answers."""

    page: int
    per_page: int
    count: int
    total_count: int
    total_pages: int


class CfZoneListJson(TypedDict):
    """Answer to ``GET /zones``."""

    result: list[CfZoneJson]
    result_info: CfResultInfoJson
    success: bool
    errors: list[CfErrorJson]
    messages: list[CfErrorJson]


class CfRecordListJson(TypedDict):
    """Answer to ``GET /zones/{zid}/dns_records``."""

    result: list[CfRecordJson]
    success: bool
    errors: list[CfErrorJson]
    messages: list[CfErrorJson]
    result_info: CfResultInfoJson


class CfRecordResultJson(TypedDict):
    """Answer to ``GET``/``PATCH /zones/{zid}/dns_records/{rid}``."""

    result: CfRecordJson
    success: bool
    errors: list[CfErrorJson]
    messages: list[CfErrorJson]


class CfFailureJson(TypedDict):
    """A Cloudflare error answer (every failure has this shape)."""

    success: bool
    errors: list[CfErrorJson]
    messages: list[CfErrorJson]
    result: None


class CloudflareZoneStateJson(TypedDict):
    """The mock's single zone and its records, for assertions."""

    id: str
    name: str
    records: list[CfRecordJson]


class StateJson(TypedDict):
    """Body of ``GET /state``.

    ``duckdns_ip`` is the address of the last accepted DuckDNS update (null
    before any). ``tls_errors`` lists failed TLS handshakes (peer and the
    OpenSSL reason), the first thing to read when the VM sent nothing.
    """

    duckdns_ip: str | None
    cloudflare_zone: CloudflareZoneStateJson
    tls_errors: list[str]


class ReadyJson(TypedDict):
    """The single line the command prints on stdout once it is serving."""

    https_port: int
    control_port: int
    ca_cert: str


class _ErrorJson(TypedDict):
    error: str


# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------


def _is_ipv4(text: str) -> bool:
    try:
        ipaddress.IPv4Address(text)
    except ValueError:
        return False
    return True


@dataclass(frozen=True)
class CloudflareRecordSeed:
    """An A record that exists in the mock zone before the updater runs."""

    name: str
    content: str


@dataclass(frozen=True)
class MockConfig:
    """What the mock accepts and reports. Validated on construction.

    Raises ``ValueError`` naming the offending field (never its value).
    """

    public_ip: str = "203.0.113.10"
    duckdns_domain: str = "wgtest"
    duckdns_token: str = "11111111-2222-3333-4444-555555555555"
    cloudflare_zone: str = "example.com"
    cloudflare_token: str = "mock-cloudflare-api-token-00000000000000"
    cloudflare_records: tuple[CloudflareRecordSeed, ...] = (
        CloudflareRecordSeed("vpn.example.com", "192.0.2.1"),
    )

    def __post_init__(self) -> None:
        if not _is_ipv4(self.public_ip):
            raise ValueError("public_ip must be an IPv4 address")
        if not _DUCKDNS_SUBDOMAIN_FORMAT.fullmatch(self.duckdns_domain):
            raise ValueError("duckdns_domain must match [a-z0-9-]{1,63} (no .duckdns.org)")
        if not _DUCKDNS_TOKEN_FORMAT.fullmatch(self.duckdns_token):
            raise ValueError("duckdns_token must match [A-Za-z0-9-]{1,100}")
        if not _HOSTNAME_FORMAT.fullmatch(self.cloudflare_zone):
            raise ValueError("cloudflare_zone must be a lower-case DNS name")
        if not _CF_TOKEN_FORMAT.fullmatch(self.cloudflare_token):
            raise ValueError("cloudflare_token must match [A-Za-z0-9_-]{40,80}")
        names: set[str] = set()
        for seed in self.cloudflare_records:
            in_zone = seed.name == self.cloudflare_zone or seed.name.endswith("." + self.cloudflare_zone)
            if not _HOSTNAME_FORMAT.fullmatch(seed.name) or not in_zone:
                raise ValueError("cloudflare_records names must be lower-case names inside cloudflare_zone")
            if seed.name in names:
                raise ValueError("cloudflare_records names must be unique")
            if not _is_ipv4(seed.content):
                raise ValueError("cloudflare_records content must be an IPv4 address")
            names.add(seed.name)

    def to_json(self) -> ConfigJson:
        """Return the ``ConfigJson`` form used by the control API."""
        return {
            "public_ip": self.public_ip,
            "duckdns_domain": self.duckdns_domain,
            "duckdns_token": self.duckdns_token,
            "cloudflare_zone": self.cloudflare_zone,
            "cloudflare_token": self.cloudflare_token,
            "cloudflare_records": [{"name": s.name, "content": s.content} for s in self.cloudflare_records],
        }

    @staticmethod
    def from_json(raw: object) -> MockConfig:
        """Build a config from parsed JSON; every key must be present."""
        if not isinstance(raw, dict):
            raise ValueError("config must be a JSON object")
        expected = set(ConfigJson.__required_keys__)
        if set(raw) != expected:
            raise ValueError("config keys must be exactly: " + ", ".join(sorted(expected)))
        strings: dict[str, str] = {}
        for key in expected - {"cloudflare_records"}:
            value: object = raw[key]
            if not isinstance(value, str):
                raise ValueError(f"{key} must be a string")
            strings[key] = value
        records_raw: object = raw["cloudflare_records"]
        if not isinstance(records_raw, list):
            raise ValueError("cloudflare_records must be a list")
        seeds: list[CloudflareRecordSeed] = []
        for item in records_raw:
            if not isinstance(item, dict) or set(item) != {"name", "content"}:
                raise ValueError("each cloudflare_records entry must be {name, content}")
            name: object = item["name"]
            content: object = item["content"]
            if not isinstance(name, str) or not isinstance(content, str):
                raise ValueError("cloudflare_records name and content must be strings")
            seeds.append(CloudflareRecordSeed(name, content))
        return MockConfig(
            public_ip=strings["public_ip"],
            duckdns_domain=strings["duckdns_domain"],
            duckdns_token=strings["duckdns_token"],
            cloudflare_zone=strings["cloudflare_zone"],
            cloudflare_token=strings["cloudflare_token"],
            cloudflare_records=tuple(seeds),
        )


# --------------------------------------------------------------------------
# Certificates
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class TlsFiles:
    """Paths of the generated certificate material."""

    ca_cert: Path
    server_cert: Path
    server_key: Path


_OPENSSL_CONFIG = f"""\
[req]
distinguished_name = req_dn
prompt = no

[req_dn]
CN = unused

[ca_ext]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash

[server_ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = {",".join("DNS:" + host for host in SERVED_HOSTS)}
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
"""


def _run_openssl(args: list[str]) -> bytes:
    """Run ``openssl`` with an argument list; return stdout or raise."""
    completed = subprocess.run(args, capture_output=True, timeout=OPENSSL_TIMEOUT_SECONDS, check=False)
    if completed.returncode != 0:
        detail = completed.stderr.decode("utf-8", "replace").strip()
        raise RuntimeError(f"openssl {args[1]} failed ({completed.returncode}): {detail}")
    return completed.stdout


def _write_private_file(path: Path, data: bytes) -> None:
    """Create ``path`` with mode 600 (replacing any old file) and write data."""
    path.unlink(missing_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, data)
    finally:
        os.close(fd)


def _random_serial() -> str:
    return str(secrets.randbits(63) | 1)


def generate_tls_files(cert_dir: Path) -> TlsFiles:
    """Create a fresh test CA and a server certificate for ``SERVED_HOSTS``.

    ``cert_dir`` is created (mode 700) if missing; previous files of the
    same names are replaced. Raises ``RuntimeError`` if ``openssl`` is
    missing or fails.
    """
    openssl = shutil.which("openssl")
    if openssl is None:
        raise RuntimeError("openssl not found on PATH")
    cert_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    config = cert_dir / "openssl.cnf"
    ca_key = cert_dir / "ca.key"
    ca_cert = cert_dir / "ca.crt"
    server_key = cert_dir / "server.key"
    server_csr = cert_dir / "server.csr"
    server_cert = cert_dir / "server.crt"
    days = str(CERT_VALIDITY_DAYS)

    config.write_text(_OPENSSL_CONFIG, encoding="ascii")
    _write_private_file(ca_key, _run_openssl([openssl, "genrsa", "2048"]))
    _run_openssl([
        openssl, "req", "-new", "-x509", "-config", str(config), "-extensions", "ca_ext",
        "-key", str(ca_key), "-subj", "/CN=wireview-openwrt mock DDNS test CA",
        "-days", days, "-sha256", "-set_serial", _random_serial(), "-out", str(ca_cert),
    ])
    _write_private_file(server_key, _run_openssl([openssl, "genrsa", "2048"]))
    _run_openssl([
        openssl, "req", "-new", "-config", str(config), "-key", str(server_key),
        "-subj", "/CN=" + DUCKDNS_HOST, "-out", str(server_csr),
    ])
    _run_openssl([
        openssl, "x509", "-req", "-in", str(server_csr), "-CA", str(ca_cert), "-CAkey", str(ca_key),
        "-set_serial", _random_serial(), "-days", days, "-sha256",
        "-extfile", str(config), "-extensions", "server_ext", "-out", str(server_cert),
    ])
    server_csr.unlink()
    return TlsFiles(ca_cert=ca_cert, server_cert=server_cert, server_key=server_key)


# --------------------------------------------------------------------------
# Provider behaviour
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class _Request:
    client: str
    method: str
    host: str
    target: str
    path: str
    query: dict[str, list[str]]
    headers: dict[str, str]
    body: bytes


@dataclass(frozen=True)
class _Response:
    status: int
    content_type: str | None
    body: bytes
    route: Route


@dataclass
class _CfRecord:
    id: str
    name: str
    type: str
    content: str
    created_on: str
    modified_on: str

    def to_json(self) -> CfRecordJson:
        return {
            "id": self.id,
            "name": self.name,
            "type": self.type,
            "content": self.content,
            "proxiable": True,
            "proxied": False,
            "ttl": 1,
            "settings": {},
            "meta": {},
            "comment": None,
            "tags": [],
            "created_on": self.created_on,
            "modified_on": self.modified_on,
        }


def _cf_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _cf_id() -> str:
    return secrets.token_hex(16)


def _compact_json(value: object) -> bytes:
    return json.dumps(value, separators=(",", ":")).encode("utf-8")


def _first(query: dict[str, list[str]], key: str) -> str | None:
    values = query.get(key)
    return values[0] if values else None


def _printable(text: str) -> str:
    """Escape control and non-ASCII characters for one-line log output."""
    return "".join(c if " " <= c <= "~" else f"\\x{ord(c):02x}" for c in text)


_NOT_FOUND = _Response(404, "text/plain; charset=utf-8", b"404 page not found\n", "not_found")


class _ProviderState:
    """Configuration, provider data and the request log, behind one lock."""

    def __init__(self, config: MockConfig, log_to_stderr: bool) -> None:
        self._lock = threading.Lock()
        self._log_to_stderr = log_to_stderr
        self._requests: collections.deque[RequestRecord] = collections.deque(maxlen=MAX_RECORDED_REQUESTS)
        self._tls_errors: collections.deque[str] = collections.deque(maxlen=MAX_RECORDED_TLS_ERRORS)
        self._seq = 0
        self._config = config
        self._zone_id = ""
        self._account_id = ""
        self._records: list[_CfRecord] = []
        self._duckdns_ip: str | None = None
        self._apply(config)

    def _apply(self, config: MockConfig) -> None:
        now = _cf_timestamp()
        self._config = config
        self._zone_id = _cf_id()
        self._account_id = _cf_id()
        self._records = [_CfRecord(_cf_id(), s.name, "A", s.content, now, now) for s in config.cloudflare_records]
        self._duckdns_ip = None

    # -- control ----------------------------------------------------------

    def configure(self, config: MockConfig) -> None:
        with self._lock:
            self._apply(config)

    def config(self) -> MockConfig:
        with self._lock:
            return self._config

    def requests(self) -> list[RequestRecord]:
        with self._lock:
            return [cast(RequestRecord, dict(r)) for r in self._requests]

    def clear_requests(self) -> None:
        with self._lock:
            self._requests.clear()

    def state(self) -> StateJson:
        with self._lock:
            return {
                "duckdns_ip": self._duckdns_ip,
                "cloudflare_zone": {
                    "id": self._zone_id,
                    "name": self._config.cloudflare_zone,
                    "records": [r.to_json() for r in self._records],
                },
                "tls_errors": list(self._tls_errors),
            }

    def note_tls_error(self, client: str, reason: str) -> None:
        line = f"{client}: {reason}"
        with self._lock:
            self._tls_errors.append(line)
        if self._log_to_stderr:
            print(f"mock_ddns: TLS handshake failed: {_printable(line)}", file=sys.stderr, flush=True)

    # -- serving ----------------------------------------------------------

    def respond(self, request: _Request) -> _Response:
        """Answer a complete, well-framed request and record it."""
        with self._lock:
            response = self._route(request)
            self._record(request, response)
        return response

    def reject(self, request: _Request, status: int) -> _Response:
        """Record and return a framing error answer (no routing)."""
        response = _Response(status, "text/plain; charset=utf-8", f"{status}\n".encode("ascii"), "rejected")
        with self._lock:
            self._record(request, response)
        return response

    def record_protocol_error(self, request: _Request, status: int) -> None:
        """Record a request that ``http.server`` refused before routing."""
        with self._lock:
            self._record(request, _Response(status, None, b"", "protocol_error"))

    def _record(self, request: _Request, response: _Response) -> None:
        self._seq += 1
        self._requests.append({
            "seq": self._seq,
            "time": time.time(),
            "client": request.client,
            "method": request.method,
            "host": request.host,
            "target": request.target,
            "path": request.path,
            "query": request.query,
            "headers": request.headers,
            "body": request.body.decode("utf-8", "replace"),
            "status": response.status,
            "route": response.route,
        })
        if self._log_to_stderr:
            where = _printable(f"{request.method} {request.host}{request.path}")
            print(f"mock_ddns: {where} -> {response.status} {response.route}", file=sys.stderr, flush=True)

    def _route(self, request: _Request) -> _Response:
        if request.host == DUCKDNS_HOST:
            return self._duckdns(request)
        if request.host == CLOUDFLARE_HOST:
            return self._cloudflare(request)
        if request.host == CHECKIP_HOST:
            return self._checkip(request)
        return _NOT_FOUND

    # -- checkip.amazonaws.com --------------------------------------------

    def _checkip(self, request: _Request) -> _Response:
        if request.method != "GET" or request.path != "/":
            return _NOT_FOUND
        body = (self._config.public_ip + "\n").encode("ascii")
        return _Response(200, "text/plain;charset=UTF-8", body, "checkip")

    # -- www.duckdns.org --------------------------------------------------

    def _duckdns(self, request: _Request) -> _Response:
        if request.method != "GET" or request.path != "/update":
            return _NOT_FOUND
        token = _first(request.query, "token")
        domains = _first(request.query, "domains")
        ip = _first(request.query, "ip") or ""
        accepted = (
            token == self._config.duckdns_token
            and bool(domains)
            and all(self._is_own_duckdns_name(name) for name in (domains or "").split(","))
            and (ip == "" or _is_ipv4(ip))
        )
        if accepted:
            self._duckdns_ip = ip or self._config.public_ip
        return _Response(200, None, b"OK" if accepted else b"KO", "duckdns.update")

    def _is_own_duckdns_name(self, name: str) -> bool:
        name = name.strip().lower()
        if name.endswith(".duckdns.org"):
            name = name[: -len(".duckdns.org")]
        return name == self._config.duckdns_domain

    # -- api.cloudflare.com -----------------------------------------------

    def _cloudflare(self, request: _Request) -> _Response:
        path = request.path
        records_match = _CF_RECORDS_PATH.fullmatch(path)
        record_match = _CF_RECORD_PATH.fullmatch(path)
        zone_id = ""
        record_id = ""
        route: Route
        if path == _CF_PREFIX + "/zones" and request.method == "GET":
            route = "cloudflare.list_zones"
        elif records_match is not None and request.method == "GET":
            route = "cloudflare.list_dns_records"
            zone_id = records_match.group(1)
        elif record_match is not None and request.method in ("GET", "PATCH"):
            route = "cloudflare.get_dns_record" if request.method == "GET" else "cloudflare.patch_dns_record"
            zone_id, record_id = record_match.group(1), record_match.group(2)
        else:
            return _NOT_FOUND

        auth_failure = self._cf_authenticate(request.headers, route)
        if auth_failure is not None:
            return auth_failure

        if route == "cloudflare.list_zones":
            return self._cf_list_zones(request)
        if zone_id != self._zone_id:
            return _cf_failure(400, route, [{
                "code": 7003,
                "message": f"Could not route to /zones/{zone_id}/dns_records, perhaps your object identifier is invalid?",
            }])
        if route == "cloudflare.list_dns_records":
            return self._cf_list_records(request)
        record = next((r for r in self._records if r.id == record_id), None)
        if record is None:
            return _cf_failure(404, route, [{"code": 81044, "message": "Record does not exist."}])
        if route == "cloudflare.get_dns_record":
            return _cf_record_result(record, route)
        return self._cf_patch_record(request, record)

    def _cf_authenticate(self, headers: dict[str, str], route: Route) -> _Response | None:
        authorization = headers.get("authorization")
        if authorization is None:
            errors: list[CfErrorJson] = []
            if "x-auth-email" not in headers:
                errors.append({"code": 9106, "message": "Missing X-Auth-Email header"})
            if "x-auth-key" not in headers:
                errors.append({"code": 9107, "message": "Missing X-Auth-Key header"})
            if not errors:  # legacy global API keys are never accepted by the mock
                errors.append({"code": 9103, "message": "Unknown X-Auth-Key or X-Auth-Email"})
            return _cf_failure(403, route, errors)
        scheme, _, token = authorization.partition(" ")
        if scheme != "Bearer" or not _CF_TOKEN_FORMAT.fullmatch(token):
            return _cf_failure(400, route, [{
                "code": 6003,
                "message": "Invalid request headers",
                "error_chain": [{"code": 6111, "message": "Invalid format for Authorization header"}],
            }])
        if not secrets.compare_digest(token, self._config.cloudflare_token):
            return _cf_failure(403, route, [{"code": 9109, "message": "Invalid access token"}])
        return None

    def _cf_list_zones(self, request: _Request) -> _Response:
        wanted = _first(request.query, "name")
        zone: CfZoneJson = {
            "id": self._zone_id,
            "name": self._config.cloudflare_zone,
            "status": "active",
            "paused": False,
            "type": "full",
            "development_mode": 0,
            "name_servers": ["ns1.mock.invalid", "ns2.mock.invalid"],
            "account": {"id": self._account_id, "name": "Mock account"},
        }
        zones = [zone] if wanted is None or wanted.lower() == zone["name"] else []
        body: CfZoneListJson = {
            "result": zones,
            "result_info": _cf_result_info(len(zones), 20),
            "success": True,
            "errors": [],
            "messages": [],
        }
        return _Response(200, "application/json", _compact_json(body), "cloudflare.list_zones")

    def _cf_list_records(self, request: _Request) -> _Response:
        name = _first(request.query, "name")
        record_type = _first(request.query, "type")
        matches = [
            r.to_json() for r in self._records
            if (name is None or r.name == name.lower()) and (record_type is None or r.type == record_type.upper())
        ]
        body: CfRecordListJson = {
            "result": matches,
            "success": True,
            "errors": [],
            "messages": [],
            "result_info": _cf_result_info(len(matches), 100),
        }
        return _Response(200, "application/json", _compact_json(body), "cloudflare.list_dns_records")

    def _cf_patch_record(self, request: _Request, record: _CfRecord) -> _Response:
        route: Route = "cloudflare.patch_dns_record"
        try:
            patch: object = json.loads(request.body)
        except (ValueError, RecursionError):
            patch = None
        if not isinstance(patch, dict):
            return _cf_failure(400, route, [{"code": 9207, "message": "Request body is invalid."}])
        if "content" in patch:
            content: object = patch["content"]
            if not isinstance(content, str) or not _is_ipv4(content):
                return _cf_failure(400, route, [{
                    "code": 9005, "message": "Content for A record must be a valid IPv4 address.",
                }])
            record.content = content
            record.modified_on = _cf_timestamp()
        return _cf_record_result(record, route)


def _cf_result_info(count: int, per_page: int) -> CfResultInfoJson:
    return {
        "page": 1,
        "per_page": per_page,
        "count": count,
        "total_count": count,
        "total_pages": 1 if count else 0,
    }


def _cf_failure(status: int, route: Route, errors: list[CfErrorJson]) -> _Response:
    body: CfFailureJson = {"success": False, "errors": errors, "messages": [], "result": None}
    return _Response(status, "application/json", _compact_json(body), route)


def _cf_record_result(record: _CfRecord, route: Route) -> _Response:
    body: CfRecordResultJson = {"result": record.to_json(), "success": True, "errors": [], "messages": []}
    return _Response(200, "application/json", _compact_json(body), route)


# --------------------------------------------------------------------------
# HTTP plumbing
# --------------------------------------------------------------------------


def _header_dict(headers: Message | None) -> dict[str, str]:
    result: dict[str, str] = {}
    if headers is None:
        return result
    for name, value in headers.items():
        key = name.lower()
        result[key] = f"{result[key]}, {value}" if key in result else str(value)
    return result


def _normalise_host(value: str) -> str:
    host = value.strip().lower()
    name, sep, port = host.rpartition(":")
    if sep and port.isascii() and port.isdigit():
        host = name
    return host.rstrip(".")


def _client_text(client_address: tuple[str, int] | str) -> str:
    if isinstance(client_address, tuple):
        return f"{client_address[0]}:{client_address[1]}"
    return str(client_address)


class _LoopbackServer(ThreadingHTTPServer):
    """Threading HTTP server that skips the reverse DNS lookup on bind."""

    daemon_threads = True

    def server_bind(self) -> None:
        socketserver.TCPServer.server_bind(self)
        self.server_name = LISTEN_ADDRESS
        self.server_port = int(self.socket.getsockname()[1])

    def handle_error(self, request: socket.socket | tuple[bytes, socket.socket], client_address: tuple[str, int] | str) -> None:
        error = sys.exc_info()[1]
        name = type(error).__name__ if error is not None else "unknown error"
        print(f"mock_ddns: error on connection from {_client_text(client_address)}: {name}", file=sys.stderr, flush=True)


class _ProviderServer(_LoopbackServer):
    """HTTPS server; the TLS handshake runs in the per-connection thread."""

    def __init__(self, port: int, tls_context: ssl.SSLContext, state: _ProviderState) -> None:
        self.tls_context = tls_context
        self.state = state
        super().__init__((LISTEN_ADDRESS, port), _ProviderHandler)

    def finish_request(self, request: socket.socket | tuple[bytes, socket.socket], client_address: tuple[str, int] | str) -> None:
        if not isinstance(request, socket.socket):
            return
        request.settimeout(SOCKET_TIMEOUT_SECONDS)
        try:
            tls_socket = self.tls_context.wrap_socket(request, server_side=True)
        except (ssl.SSLError, OSError) as error:
            reason = getattr(error, "reason", None) or type(error).__name__
            self.state.note_tls_error(_client_text(client_address), str(reason))
            return
        try:
            _ProviderHandler(tls_socket, client_address, self)
        finally:
            tls_socket.close()


class _ProviderHandler(BaseHTTPRequestHandler):
    """Frames one request, hands it to ``_ProviderState`` and sends the answer."""

    protocol_version = "HTTP/1.1"
    timeout = SOCKET_TIMEOUT_SECONDS

    def _provider_state(self) -> _ProviderState:
        if not isinstance(self.server, _ProviderServer):
            raise TypeError("handler attached to the wrong server")
        return self.server.state

    def do_GET(self) -> None:
        self._serve()

    def do_POST(self) -> None:
        self._serve()

    def do_PUT(self) -> None:
        self._serve()

    def do_PATCH(self) -> None:
        self._serve()

    def do_DELETE(self) -> None:
        self._serve()

    def _serve(self) -> None:
        self.close_connection = True
        state = self._provider_state()
        headers = _header_dict(self.headers)
        split = urllib.parse.urlsplit(self.path)
        request = _Request(
            client=_client_text(self.client_address),
            method=self.command,
            host=_normalise_host(headers.get("host", "")),
            target=self.path,
            path=split.path,
            query={},
            headers=headers,
            body=b"",
        )
        if "transfer-encoding" in headers:
            self._send(state.reject(request, 501))
            return
        length_text = headers.get("content-length", "0").strip()
        if not _CONTENT_LENGTH_FORMAT.fullmatch(length_text):
            self._send(state.reject(request, 400))
            return
        length = int(length_text)
        if length > MAX_BODY_BYTES:
            self._discard(min(length, MAX_DISCARD_BYTES))
            self._send(state.reject(request, 413))
            return
        try:
            body = self.rfile.read(length)
        except TimeoutError:
            self._send(state.reject(request, 408))
            return
        if len(body) != length:
            self._send(state.reject(replace(request, body=body), 400))
            return
        try:
            query = urllib.parse.parse_qs(split.query, keep_blank_values=True, max_num_fields=MAX_QUERY_FIELDS)
        except ValueError:
            self._send(state.reject(replace(request, body=body), 400))
            return
        self._send(state.respond(replace(request, query=query, body=body)))

    def _discard(self, count: int) -> None:
        """Read and drop an oversized body so the client can read the 413."""
        try:
            while count > 0:
                chunk = self.rfile.read(min(count, 16 * 1024))
                if not chunk:
                    return
                count -= len(chunk)
        except OSError:
            return

    def _send(self, response: _Response) -> None:
        self.send_response(response.status)
        if response.content_type is not None:
            self.send_header("Content-Type", response.content_type)
        self.send_header("Content-Length", str(len(response.body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(response.body)

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        """Record protocol errors raised by ``http.server`` itself, then answer."""
        headers = _header_dict(getattr(self, "headers", None))
        target = str(getattr(self, "path", "") or "")
        request = _Request(
            client=_client_text(self.client_address),
            method=str(getattr(self, "command", "") or ""),
            host=_normalise_host(headers.get("host", "")),
            target=target,
            path=urllib.parse.urlsplit(target).path,
            query={},
            headers=headers,
            body=b"",
        )
        self._provider_state().record_protocol_error(request, code)
        super().send_error(code, message, explain)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - stdlib signature
        """Silence ``http.server`` logging: it would print query strings (tokens)."""


class _ControlServer(_LoopbackServer):
    def __init__(self, port: int, state: _ProviderState) -> None:
        self.state = state
        super().__init__((LISTEN_ADDRESS, port), _ControlHandler)


class _ControlHandler(BaseHTTPRequestHandler):
    """Loopback JSON control API; see the module docstring."""

    protocol_version = "HTTP/1.1"
    timeout = SOCKET_TIMEOUT_SECONDS

    def _control_server(self) -> _ControlServer:
        if not isinstance(self.server, _ControlServer):
            raise TypeError("handler attached to the wrong server")
        return self.server

    def _control_state(self) -> _ProviderState:
        return self._control_server().state

    def _host_allowed(self) -> bool:
        """Refuse other Host values so a browser cannot reach it by DNS rebinding."""
        port = self._control_server().server_port
        host = (self.headers.get("Host") or "").strip().lower()
        return host in (f"127.0.0.1:{port}", f"localhost:{port}")

    def do_GET(self) -> None:
        if not self._host_allowed():
            self._send_json(403, {"error": "bad Host header"})
            return
        state = self._control_state()
        if self.path == "/config":
            self._send_json(200, state.config().to_json())
        elif self.path == "/requests":
            self._send_json(200, state.requests())
        elif self.path == "/state":
            self._send_json(200, state.state())
        else:
            self._send_json(404, {"error": "unknown path"})

    def do_PUT(self) -> None:
        if not self._host_allowed():
            self._send_json(403, {"error": "bad Host header"})
            return
        if self.path != "/config":
            self._send_json(404, {"error": "unknown path"})
            return
        length_text = (self.headers.get("Content-Length") or "").strip()
        if "Transfer-Encoding" in self.headers or not _CONTENT_LENGTH_FORMAT.fullmatch(length_text):
            self._send_json(411, {"error": "Content-Length required"})
            return
        length = int(length_text)
        if length > MAX_BODY_BYTES:
            self._send_json(413, {"error": "body too large"})
            return
        try:
            config = MockConfig.from_json(json.loads(self.rfile.read(length)))
        except (ValueError, RecursionError) as error:
            self._send_json(400, {"error": str(error)})
            return
        self._control_state().configure(config)
        self._send_json(200, config.to_json())

    def do_DELETE(self) -> None:
        if not self._host_allowed():
            self._send_json(403, {"error": "bad Host header"})
            return
        if self.path != "/requests":
            self._send_json(404, {"error": "unknown path"})
            return
        self._control_state().clear_requests()
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _send_json(self, status: int, value: ConfigJson | StateJson | list[RequestRecord] | _ErrorJson) -> None:
        body = json.dumps(value).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - stdlib signature
        """Silence ``http.server`` logging."""


# --------------------------------------------------------------------------
# Public interface
# --------------------------------------------------------------------------


class MockDdns:
    """The mock: an HTTPS provider server plus a loopback control server.

    ``start()`` generates the certificates into ``cert_dir``, binds both
    servers on 127.0.0.1 (port 0 = any free port) and serves in daemon
    threads. ``stop()`` shuts both down; it is safe to call twice. Use as a
    context manager to get both. Ports are readable after ``start()``.
    """

    def __init__(
        self,
        cert_dir: Path,
        config: MockConfig | None = None,
        https_port: int = 0,
        control_port: int = 0,
        log_to_stderr: bool = False,
    ) -> None:
        self._cert_dir = cert_dir
        self._requested_https_port = https_port
        self._requested_control_port = control_port
        self._state = _ProviderState(config or MockConfig(), log_to_stderr)
        self._tls_files: TlsFiles | None = None
        self._servers: list[_LoopbackServer] = []
        self._threads: list[threading.Thread] = []

    def start(self) -> None:
        """Generate certificates, bind and start serving."""
        if self._servers:
            raise RuntimeError("already started")
        tls_files = generate_tls_files(self._cert_dir)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(certfile=tls_files.server_cert, keyfile=tls_files.server_key)
        try:
            self._servers.append(_ProviderServer(self._requested_https_port, context, self._state))
            self._servers.append(_ControlServer(self._requested_control_port, self._state))
        except OSError:
            self.stop()
            raise
        self._tls_files = tls_files
        for server in self._servers:
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True)
            thread.start()
            self._threads.append(thread)

    def stop(self) -> None:
        """Stop serving and close the sockets. Generated files are kept."""
        for server in self._servers:
            if self._threads:
                server.shutdown()
            server.server_close()
        for thread in self._threads:
            thread.join(timeout=5)
        self._servers = []
        self._threads = []

    def __enter__(self) -> MockDdns:
        self.start()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.stop()

    def _server(self, index: int) -> _LoopbackServer:
        if not self._servers:
            raise RuntimeError("not started")
        return self._servers[index]

    @property
    def https_port(self) -> int:
        """Port of the HTTPS provider server on 127.0.0.1."""
        return self._server(0).server_port

    @property
    def control_port(self) -> int:
        """Port of the plain-HTTP control server on 127.0.0.1."""
        return self._server(1).server_port

    @property
    def ca_cert_path(self) -> Path:
        """PEM file of the test CA, to install in the VM's trust store."""
        if self._tls_files is None:
            raise RuntimeError("not started")
        return self._tls_files.ca_cert

    def configure(self, config: MockConfig) -> None:
        """Replace the configuration and reset provider data (log is kept)."""
        self._state.configure(config)

    def config(self) -> MockConfig:
        """Return the current configuration."""
        return self._state.config()

    def requests(self) -> list[RequestRecord]:
        """Return a copy of the request log, oldest first."""
        return self._state.requests()

    def clear_requests(self) -> None:
        """Empty the request log."""
        self._state.clear_requests()

    def state(self) -> StateJson:
        """Return the DuckDNS address, the Cloudflare zone and TLS errors."""
        return self._state.state()


class MockControlClient:
    """The same control calls as ``MockDdns``, over the control port.

    For tests that run the mock as a separate process. Raises
    ``RuntimeError`` with the mock's error text on a non-2xx answer.
    """

    def __init__(self, control_port: int, timeout: float = SOCKET_TIMEOUT_SECONDS) -> None:
        self._base = f"http://127.0.0.1:{control_port}"
        self._timeout = timeout
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _call(self, method: str, path: str, body: bytes | None = None) -> object:
        request = urllib.request.Request(self._base + path, data=body, method=method)
        if body is not None:
            request.add_header("Content-Type", "application/json")
        try:
            with self._opener.open(request, timeout=self._timeout) as answer:
                raw = answer.read()
        except urllib.error.HTTPError as error:
            raise RuntimeError(f"{method} {path}: {error.code} {error.read().decode('utf-8', 'replace')}") from None
        parsed: object = json.loads(raw) if raw else None
        return parsed

    def configure(self, config: MockConfig) -> None:
        """``PUT /config``."""
        self._call("PUT", "/config", json.dumps(config.to_json()).encode("utf-8"))

    def config(self) -> MockConfig:
        """``GET /config``."""
        return MockConfig.from_json(self._call("GET", "/config"))

    def requests(self) -> list[RequestRecord]:
        """``GET /requests``."""
        records = self._call("GET", "/requests")
        if not isinstance(records, list):
            raise RuntimeError("GET /requests did not return a list")
        return cast(list[RequestRecord], records)

    def clear_requests(self) -> None:
        """``DELETE /requests``."""
        self._call("DELETE", "/requests")

    def state(self) -> StateJson:
        """``GET /state``."""
        state = self._call("GET", "/state")
        if not isinstance(state, dict):
            raise RuntimeError("GET /state did not return an object")
        return cast(StateJson, state)


def _port(text: str) -> int:
    value = int(text)
    if not 0 <= value <= 65535:
        raise argparse.ArgumentTypeError("port must be 0-65535")
    return value


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point; see the module docstring."""
    parser = argparse.ArgumentParser(description="HTTPS mock of DuckDNS, Cloudflare v4 and checkip.amazonaws.com.")
    parser.add_argument("--port", type=_port, default=0, help="HTTPS port on 127.0.0.1 (default 0: any free port)")
    parser.add_argument("--control-port", type=_port, default=0, help="control API port on 127.0.0.1 (default 0)")
    parser.add_argument("--cert-dir", type=Path, required=True, help="directory for the generated CA and keys")
    parser.add_argument("--config", type=Path, help="JSON file in the PUT /config shape (default: built-in test values)")
    args = parser.parse_args(argv)
    config_path: Path | None = args.config
    try:
        config = MockConfig() if config_path is None else MockConfig.from_json(json.loads(config_path.read_text("utf-8")))
    except (OSError, ValueError) as error:
        parser.error(f"--config: {error}")

    stop = threading.Event()

    def request_stop(signum: int, frame: FrameType | None) -> None:
        stop.set()

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)
    with MockDdns(args.cert_dir, config, args.port, args.control_port, log_to_stderr=True) as mock:
        ready: ReadyJson = {
            "https_port": mock.https_port,
            "control_port": mock.control_port,
            "ca_cert": str(mock.ca_cert_path.resolve()),
        }
        print(json.dumps(ready), flush=True)
        stop.wait()
    return 0


if __name__ == "__main__":
    sys.exit(main())
