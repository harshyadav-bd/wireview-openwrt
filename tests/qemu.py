"""QEMU harness for the wireview-openwrt end-to-end tests.

Reusable mechanics only; the scenarios live in ``test_e2e.py``.

* ``fetch_image``: download, verify and cache the official x86-64 images.
* ``Lab``: a context manager owning a run directory, the VMs started in it and
  their throwaway overlays. Leaving it (normally, by exception, Ctrl-C,
  SIGTERM or SIGHUP) kills every QEMU it started and deletes the overlays;
  QEMUs orphaned by a SIGKILLed harness are reaped by the next ``Lab``.
* ``VM`` and ``Console``: start/stop a guest, drive its serial console
  (``run`` for commands with output and exit status, ``expect``/``send`` for
  typing into an interactive program), copy files in.
* ``UserNet`` and ``Link``: the network pieces of the test topology, composed
  by ``Lab.router``, ``Lab.lanhost`` and ``Lab.client``.
* ``decode_qr``: recover a ``qrencode -t ansiutf8`` code from console bytes.
* ``WgConfig``/``wg_up``/``wg_handshake_age``: drive the client's kernel
  WireGuard from a decoded config.
* ``trust_ca``/``override_hosts``: test-only guest setup for the DDNS mock.

Standard library only. Requires ``qemu-system-x86_64``, ``qemu-img`` and, for
``decode_qr``, ``zbarimg`` on PATH.
"""

from __future__ import annotations

import atexit
import contextlib
import dataclasses
import fcntl
import hashlib
import os
import re
import secrets
import shlex
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import types
import urllib.request
import zlib
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import IO, Final, NoReturn, Self, TypeAlias

TESTS_DIR: Final = Path(__file__).resolve().parent
CACHE_DIR: Final = TESTS_DIR / ".cache"
RUN_DIR: Final = CACHE_DIR / "run"
LOG_DIR: Final = CACHE_DIR / "logs"

# Pinned from the release pages. Each must also match upstream's sha256sums file
# at download time.
IMAGE_SHA256: Final[dict[str, str]] = {
    "24.10.8": "23872c64fdb66d0765e0d17f71453a66e7a91e9ecb10606d5f738e6d166e14ae",
    "25.12.7": "968ef1e1c9aaa312048a13f175c9fe98de758b304fffa08cb9e61e182fca4821",
}
RELEASES: Final[tuple[str, ...]] = tuple(IMAGE_SHA256)
_BASE_URL: Final = "https://downloads.openwrt.org/releases/{v}/targets/x86/64/"
_IMAGE_NAME: Final = "openwrt-{v}-x86-64-generic-ext4-combined.img.gz"

BOOT_TIMEOUT: Final = 300.0
COMMAND_TIMEOUT: Final = 60.0
WG_PORT: Final = 51820

# OpenWrt's PS1 on the serial console, e.g. "root@OpenWrt:~# ". Not anchored
# to the end of the buffer: console output may already follow it.
PROMPT: Final = re.compile(rb"root@[^:\s]+:[^\r\n#]*# ")
_ANSI: Final = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_DNS_UP: Final = "netstat -lnu | grep -q '127.0.0.1:53 '"


class HarnessError(RuntimeError):
    """Something the harness could not do (download, boot, transfer...)."""


class ConsoleTimeout(HarnessError):
    """``expect`` saw neither its pattern nor its VM's exit in time."""


class CommandError(HarnessError):
    """``Console.ok`` ran a command that exited non-zero."""

    def __init__(self, command: str, result: CommandResult) -> None:
        super().__init__(
            f"command exited {result.status}: {command}\n{result.output}"
        )
        self.command = command
        self.result = result


# ---------------------------------------------------------------- images


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _upstream_sha256(version: str, name: str) -> str:
    url = _BASE_URL.format(v=version) + "sha256sums"
    with urllib.request.urlopen(url, timeout=60) as response:
        listing = response.read().decode("ascii", "replace")
    for line in listing.splitlines():
        fields = line.split()
        if len(fields) == 2 and fields[1].lstrip("*") == name:
            return fields[0].lower()
    raise HarnessError(f"{name} is not listed in {url}")


def _gunzip_first_member(src: Path, dst: Path) -> None:
    # OpenWrt appends signature metadata after the gzip stream; the gzip
    # module rejects that, so stop at the end of the first member.
    inflater = zlib.decompressobj(wbits=31)
    with src.open("rb") as fin, dst.open("wb") as fout:
        while not inflater.eof:
            chunk = fin.read(1 << 20)
            if not chunk:
                raise HarnessError(f"{src} ends inside the gzip stream")
            fout.write(inflater.decompress(chunk))
        fout.write(inflater.flush())


@contextlib.contextmanager
def _cache_lock() -> Iterator[None]:
    """Serialise downloads and image builds between test processes."""
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    with (CACHE_DIR / ".lock").open("w") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def fetch_image(version: str) -> Path:
    """Return the verified, read-only raw base image for ``version``.

    Downloads into ``tests/.cache/`` on first use. The compressed image must
    match both the hash pinned here and upstream's
    ``sha256sums`` at download time; on later uses the cached file is checked
    against the pin again and the raw image against the hash recorded when it
    was unpacked. Any mismatch raises ``HarnessError``.
    """
    if version not in IMAGE_SHA256:
        raise HarnessError(f"unknown release {version!r}; know {RELEASES}")
    with _cache_lock():
        return _fetch_image_locked(version)


def _fetch_image_locked(version: str) -> Path:
    pinned = IMAGE_SHA256[version]
    name = _IMAGE_NAME.format(v=version)
    gz_path = CACHE_DIR / name
    raw_path = CACHE_DIR / name.removesuffix(".gz")
    stamp = raw_path.with_name(raw_path.name + ".sha256")

    if not gz_path.exists():
        upstream = _upstream_sha256(version, name)
        if upstream != pinned:
            raise HarnessError(
                f"{name}: upstream sha256sums says {upstream}, pinned {pinned}"
            )
        part = gz_path.with_name(gz_path.name + ".part")
        url = _BASE_URL.format(v=version) + name
        with urllib.request.urlopen(url, timeout=60) as response, part.open(
            "wb"
        ) as out:
            shutil.copyfileobj(response, out, 1 << 20)
        got = _sha256_file(part)
        if got != pinned:
            part.unlink()
            raise HarnessError(f"{name}: downloaded {got}, pinned {pinned}")
        part.rename(gz_path)
    else:
        got = _sha256_file(gz_path)
        if got != pinned:
            raise HarnessError(
                f"cached {gz_path} has sha256 {got}, pinned {pinned}; delete it"
            )

    if raw_path.exists() and stamp.exists():
        if _sha256_file(raw_path) == stamp.read_text().strip():
            return raw_path
        raw_path.chmod(0o644)
        raw_path.unlink()
    part = raw_path.with_name(raw_path.name + ".part")
    _gunzip_first_member(gz_path, part)
    stamp.write_text(_sha256_file(part) + "\n")
    part.chmod(0o444)
    part.rename(raw_path)
    return raw_path


# ---------------------------------------------------------------- networks


@dataclasses.dataclass(frozen=True)
class GuestFwd:
    """Guest TCP connections to ``guest_ip:guest_port`` reach the host's
    ``127.0.0.1:host_port`` (one host connection per guest connection)."""

    guest_ip: str
    guest_port: int
    host_port: int


@dataclasses.dataclass(frozen=True)
class UserNet:
    """QEMU user networking (slirp): NAT to the host's internet.

    ``net`` picks the subnet; the guest's DHCP lease is ``.15`` in it and the
    host is ``.2`` (so the default gives 10.0.2.15 and 10.0.2.2). A
    ``100.64.0.0/24`` or ``203.0.113.0/24`` net gives a CGNAT or "public" WAN
    address without touching the router's config.
    ``udp_forwards``/``tcp_forwards`` are ``(host_port, guest_port)`` pairs
    bound on the host's 127.0.0.1.
    """

    net: str = "10.0.2.0/24"
    udp_forwards: tuple[tuple[int, int], ...] = ()
    tcp_forwards: tuple[tuple[int, int], ...] = ()
    guestfwds: tuple[GuestFwd, ...] = ()

    def netdev(self, netdev_id: str) -> str:
        prefix = self.net.split("/", 1)[0].rsplit(".", 1)[0]
        opts = [
            f"user,id={netdev_id}",
            f"net={self.net}",
            f"host={prefix}.2",
            f"dns={prefix}.3",
            f"dhcpstart={prefix}.15",
            "ipv6=off",
        ]
        opts += [f"hostfwd=udp:127.0.0.1:{h}-:{g}" for h, g in self.udp_forwards]
        opts += [f"hostfwd=tcp:127.0.0.1:{h}-:{g}" for h, g in self.tcp_forwards]
        for fwd in self.guestfwds:
            # cmd: runs one connector per guest connection; the tcp: form
            # connects once at startup and serves a single connection.
            connector = shlex.join(
                [sys.executable, "-I", "-c", _GUESTFWD_PUMP, str(fwd.host_port)]
            ).replace(",", ",,")  # QEMU's escape for a literal comma
            opts.append(
                f"guestfwd=tcp:{fwd.guest_ip}:{fwd.guest_port}-cmd:{connector}"
            )
        return ",".join(opts)


# Bridges the guestfwd connection (stdin/stdout) to 127.0.0.1:<port>.
_GUESTFWD_PUMP: Final = (
    "import os,socket,sys,threading\n"
    "s=socket.create_connection(('127.0.0.1',int(sys.argv[1])))\n"
    "def up():\n"
    " while d:=os.read(0,65536): s.sendall(d)\n"
    " s.shutdown(socket.SHUT_WR)\n"
    "threading.Thread(target=up,daemon=True).start()\n"
    "while d:=s.recv(65536): os.write(1,d)\n"
)


@dataclasses.dataclass(frozen=True)
class Link:
    """An Ethernet cable between two VMs (sides 0 and 1), as a pair of UDP
    sockets on the host's loopback. Order of start-up does not matter and
    either side may be restarted."""

    ports: tuple[int, int]

    def netdev(self, netdev_id: str, side: int) -> str:
        local, remote = self.ports[side], self.ports[1 - side]
        return (
            f"dgram,id={netdev_id},"
            f"local.type=inet,local.host=127.0.0.1,local.port={local},"
            f"remote.type=inet,remote.host=127.0.0.1,remote.port={remote}"
        )


@dataclasses.dataclass(frozen=True)
class Unplugged:
    """A NIC with no cable: present (so OpenWrt numbers its ports as on real
    hardware) but connected to nothing."""

    def netdev(self, netdev_id: str) -> str:
        # A hub of its own with no other port. QEMU warns "hub N is not
        # connected to host network" on stderr (the VM log); harmless.
        hub = zlib.crc32(netdev_id.encode()) >> 1  # QEMU wants an int32
        return f"hubport,id={netdev_id},hubid={hub}"


@dataclasses.dataclass(frozen=True)
class Nic:
    """One NIC as plugged into a network piece. OpenWrt x86 names NICs eth0,
    eth1... in the order given here."""

    net: UserNet | Link | Unplugged
    side: int = 0

    def netdev(self, netdev_id: str) -> str:
        if isinstance(self.net, Link):
            return self.net.netdev(netdev_id, self.side)
        return self.net.netdev(netdev_id)


def free_port(kind: socket.SocketKind = socket.SOCK_STREAM) -> int:
    """A currently unused 127.0.0.1 TCP (or ``kind``) port."""
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind(("127.0.0.1", 0))
        port: int = sock.getsockname()[1]
        return port


def free_udp_port() -> int:
    return free_port(socket.SOCK_DGRAM)


# ---------------------------------------------------------------- console


@dataclasses.dataclass(frozen=True)
class CommandResult:
    output: str  # stdout and stderr interleaved, "\r\n" turned into "\n"
    status: int


def strip_ansi(text: str) -> str:
    return _ANSI.sub("", text)


class Console:
    """Serial console of one VM: raw capture plus an expect-style driver.

    Every byte the guest writes is kept in ``raw`` (and in the VM's log
    file). ``expect`` searches from a cursor that advances past each match, so
    successive expects consume the output in order; ``mark``/``since`` give
    raw slices for things like ``decode_qr``.
    """

    def __init__(
        self,
        name: str,
        reader: IO[bytes],
        writer: IO[bytes],
        log: IO[bytes],
    ) -> None:
        self.name = name
        self._writer = writer
        self._log = log
        self._buf = bytearray()
        self._cursor = 0
        self._cond = threading.Condition()
        self._eof = False
        self._thread = threading.Thread(
            target=self._pump, args=(reader,), name=f"console-{name}", daemon=True
        )
        self._thread.start()

    def _pump(self, reader: IO[bytes]) -> None:
        fd = reader.fileno()
        while True:
            try:
                data = os.read(fd, 65536)
            except OSError:
                data = b""
            with self._cond:
                if not data:
                    self._eof = True
                    self._cond.notify_all()
                    return
                self._buf += data
                self._cond.notify_all()
            try:
                self._log.write(data)
                self._log.flush()
            except ValueError:
                pass  # log closed during teardown

    # -- capture

    @property
    def raw(self) -> bytes:
        with self._cond:
            return bytes(self._buf)

    def mark(self) -> int:
        """Offset of the end of everything captured so far."""
        with self._cond:
            return len(self._buf)

    def since(self, mark: int) -> bytes:
        with self._cond:
            return bytes(self._buf[mark:])

    @property
    def cursor(self) -> int:
        return self._cursor

    def skip(self) -> None:
        """Move the expect cursor to the end of what has been captured."""
        with self._cond:
            self._cursor = len(self._buf)

    # -- expect

    def expect(
        self, pattern: str | bytes | re.Pattern[bytes], timeout: float = COMMAND_TIMEOUT
    ) -> re.Match[bytes]:
        """Wait for ``pattern`` (a regex; ``str`` is UTF-8 encoded) to appear
        after the cursor, then move the cursor past the match.

        The buffer is searched as bytes arrive, so a pattern that can match a
        prefix of the final text (``name=(.*)``) matches early and short:
        end such patterns with ``\\r\\n``. Terminal output has "\\r\\n" line
        ends and may hold ANSI colour codes."""
        regex = _compile(pattern)
        deadline = time.monotonic() + timeout
        with self._cond:
            while True:
                found = regex.search(self._buf, self._cursor)
                if found is not None:
                    self._cursor = found.end()
                    return found
                remaining = deadline - time.monotonic()
                if self._eof or remaining <= 0:
                    tail = bytes(self._buf[max(self._cursor, len(self._buf) - 600):])
                    why = "VM exited" if self._eof else f"{timeout:.0f}s passed"
                    raise ConsoleTimeout(
                        f"{self.name}: {why} waiting for {regex.pattern!r}; "
                        f"last output:\n{tail.decode('utf-8', 'replace')}"
                    )
                self._cond.wait(min(remaining, 1.0))

    def send(self, data: str | bytes) -> None:
        """Type ``data`` exactly (Enter is ``"\\r"``, as from a keyboard)."""
        payload = data.encode() if isinstance(data, str) else data
        self._writer.write(payload)
        self._writer.flush()

    def sendline(self, line: str = "") -> None:
        self.send(line + "\r")

    def send_eof(self) -> None:
        """Ctrl-D: end of input for a program reading the terminal (only at
        the start of a line, as on any terminal)."""
        self.send(b"\x04")

    def send_intr(self) -> None:
        """Ctrl-C."""
        self.send(b"\x03")

    # -- shell commands

    def run(self, command: str, timeout: float = COMMAND_TIMEOUT) -> CommandResult:
        """Run shell code at the prompt; return its output and exit status.

        ``command`` runs in the login shell itself (``cd`` and variables
        persist), with stdin from /dev/null and stderr merged into stdout.
        The shell must be at its prompt. Output is cut between two markers,
        so the terminal's echo of the command never leaks into it.

        BusyBox's line editor truncates lines past about 500 bytes and treats
        a tab as completion, so code that is long, multi-line or holds
        control characters is copied to a file with ``put_file`` and sourced.
        Short code must not end in a comment.
        """
        tag = secrets.token_hex(4)
        body = command.strip()
        if len(body) > 400 or any(ord(ch) < 0x20 for ch in body):
            script = f"/tmp/.wv-{tag}.sh"
            self.put_file((command + "\n").encode(), script)
            body = f". {script}; rm -f {script}"
        # "{ list; }" is invalid when the list already ends in ";" or "&".
        group = f"{{ {body} }}" if body.endswith((";", "&")) else f"{{ {body}; }}"
        self.skip()
        self.sendline(
            f"printf '%s%s\\n' WV{tag} B; {group} </dev/null 2>&1; "
            f"printf '\\n%s%s %d\\n' WV{tag} E $?"
        )
        self.expect(rf"WV{tag}B\r?\n".encode(), timeout)
        start = self._cursor
        end_match = self.expect(rf"\r?\nWV{tag}E (\d+)\r?\n".encode(), timeout)
        output = bytes(self._buf[start : end_match.start()])
        self.expect(PROMPT, timeout)
        text = output.decode("utf-8", "replace").replace("\r\n", "\n")
        return CommandResult(text, int(end_match.group(1)))

    def ok(self, command: str, timeout: float = COMMAND_TIMEOUT) -> str:
        """``run`` that raises ``CommandError`` unless the status is 0."""
        result = self.run(command, timeout)
        if result.status != 0:
            raise CommandError(command, result)
        return result.output

    def wait_for(
        self, command: str, timeout: float = COMMAND_TIMEOUT, interval: float = 2.0
    ) -> str:
        """Repeat ``command`` until it exits 0; return its output."""
        deadline = time.monotonic() + timeout
        while True:
            result = self.run(command, timeout)
            if result.status == 0:
                return result.output
            if time.monotonic() > deadline:
                raise CommandError(command, result)
            time.sleep(interval)

    def put_file(self, data: bytes, path: str, mode: int = 0o644) -> None:
        """Write ``data`` (any bytes) to ``path`` in the guest, exactly.

        Stock OpenWrt has no ``stty``, ``base64`` or ``od``, so the bytes are
        typed as lines of ``printf`` format text (printable ASCII as is,
        everything else as ``\\ooo``) into a ``read`` loop in canonical tty
        mode. The guest's SHA-256 of the result is checked afterwards.
        """
        tag = secrets.token_hex(4)
        qpath = shlex.quote(path)
        self.skip()
        self.sendline(
            f"printf '%s%s\\n' WV{tag} R; "
            f"while IFS= read -r l && [ \"$l\" != %% ]; do printf \"$l\"; done "
            f">{qpath}; printf '%s%s %d\\n' WV{tag} D $?"
        )
        # Typing ahead of the loop would feed the line editor, not ``read``.
        self.expect(rf"WV{tag}R\r?\n".encode())
        lines = _printf_lines(data)
        for start in range(0, len(lines), 16):
            self.send("".join(line + "\r" for line in lines[start : start + 16]))
        self.send("%%\r")
        done = self.expect(rf"WV{tag}D (\d+)".encode(), 60 + len(data) / 500)
        self.expect(PROMPT)
        if done.group(1) != b"0":
            raise HarnessError(f"{self.name}: writing {path} failed")
        want = hashlib.sha256(data).hexdigest()
        got = self.ok(f"sha256sum {qpath}").split()[0]
        if got != want:
            raise HarnessError(f"{self.name}: {path} arrived corrupted")
        self.ok(f"chmod {mode:o} {qpath}")

    def read_text(self, path: str) -> str:
        """Contents of a text file in the guest."""
        return self.ok(f"cat {shlex.quote(path)}")


def _printf_lines(data: bytes, width: int = 1000) -> list[str]:
    """``data`` as printf format strings of at most ``width`` characters."""
    lines: list[str] = []
    current: list[str] = []
    size = 0
    for byte in data:
        literal = 0x20 <= byte < 0x7F and byte not in b"\\%"
        piece = chr(byte) if literal else f"\\{byte:03o}"
        if size + len(piece) > width:
            lines.append("".join(current))
            current, size = [], 0
        current.append(piece)
        size += len(piece)
    if current:
        lines.append("".join(current))
    return lines


def _compile(pattern: str | bytes | re.Pattern[bytes]) -> re.Pattern[bytes]:
    if isinstance(pattern, re.Pattern):
        return pattern
    if isinstance(pattern, str):
        pattern = pattern.encode()
    return re.compile(pattern)


# ---------------------------------------------------------------- VMs


class VM:
    """One QEMU guest booted from a throwaway qcow2 overlay.

    Use through ``Lab``. After ``boot``, ``console.run`` works and kernel
    messages are kept off the console. A guest ``reboot`` restarts in the
    same process (use ``VM.reboot``); a guest ``poweroff`` ends it.
    """

    def __init__(
        self,
        name: str,
        version: str,
        nics: Sequence[Nic],
        rundir: Path,
        backing: Path,
        memory_mb: int = 256,
    ) -> None:
        self.name = name
        self.version = version
        self.nics = tuple(nics)
        self.rundir = rundir
        self.backing = backing
        self.memory_mb = memory_mb
        self.overlay = rundir / f"{name}.qcow2"
        self.log_path = rundir / f"{name}.console.log"
        self._proc: subprocess.Popen[bytes] | None = None
        self._log: IO[bytes] | None = None
        self._console: Console | None = None
        self.boot_seconds = 0.0

    @property
    def console(self) -> Console:
        if self._console is None:
            raise HarnessError(f"{self.name} is not running")
        return self._console

    @property
    def pid(self) -> int | None:
        return self._proc.pid if self._proc else None

    def alive(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def qemu_args(self) -> list[str]:
        args = [
            "qemu-system-x86_64",
            "-machine", "pc,accel=tcg",
            "-cpu", "max",
            "-smp", "2",
            "-m", str(self.memory_mb),
            "-nodefaults", "-display", "none", "-vga", "none",
            "-chardev", "stdio,id=con,signal=off",
            "-serial", "chardev:con",
            "-drive", f"file={self.overlay},if=virtio,format=qcow2",
            "-device", "virtio-rng-pci",
        ]  # fmt: skip
        for index, nic in enumerate(self.nics):
            netdev_id = f"n{index}"
            mac = "52:54:00:%02x:%02x:%02x" % (
                _mac_byte(self.name), index, secrets.randbelow(256)
            )
            args += ["-netdev", nic.netdev(netdev_id)]
            args += ["-device", f"virtio-net-pci,netdev={netdev_id},mac={mac}"]
        return args

    def start(self) -> None:
        if self.alive():
            raise HarnessError(f"{self.name} already running")
        if not self.overlay.exists():
            _qemu_img(
                "create", "-q", "-f", "qcow2",
                "-b", str(self.backing), "-F", _image_format(self.backing),
                str(self.overlay),
            )  # fmt: skip
        self._log = self.log_path.open("ab")
        self._proc = subprocess.Popen(
            self.qemu_args(),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self._log,
        )
        (self.rundir / f"{self.name}.pid").write_text(f"{self._proc.pid}\n")
        assert self._proc.stdin is not None and self._proc.stdout is not None
        self._console = Console(
            self.name, self._proc.stdout, self._proc.stdin, self._log
        )

    def boot(self, timeout: float = BOOT_TIMEOUT) -> None:
        """Start (if needed) and wait until the guest has finished booting.

        Skips the GRUB countdown, presses Enter at "Please press Enter to
        activate this console", keeps kernel messages off the console
        (``dmesg -n 1``), then waits for procd's "init complete" and for
        dnsmasq to listen: the shell appears seconds before netifd and the
        services are up.
        """
        began = time.monotonic()
        if not self.alive():
            self.start()
        con = self.console
        deadline = began + timeout
        try:
            con.expect(rb"Press enter to boot the selected OS", 60)
            con.send(b"\r")
        except ConsoleTimeout:
            pass  # missed the menu: harmless, it just costs the countdown
        con.expect(
            rb"Please press Enter to activate this console",
            deadline - time.monotonic(),
        )
        while True:  # Enter can be lost like any early keystroke; repeat it
            con.sendline()
            try:
                con.expect(PROMPT, 10)
                break
            except ConsoleTimeout:
                if time.monotonic() > deadline:
                    raise
        self._sync_shell(deadline)
        con.ok("dmesg -n 1")
        con.wait_for(
            "logread 2>/dev/null | grep -q 'init complete' && " + _DNS_UP,
            max(10.0, deadline - time.monotonic()),
            interval=1.0,
        )
        self.boot_seconds = time.monotonic() - began

    def _sync_shell(self, deadline: float) -> None:
        # A line typed in the first seconds after the login prompt is
        # sometimes lost without echo (seen once in ~30 boots, while the
        # kernel was still loading modules). Repeat a harmless marker until
        # the shell answers, then let the prompt settle.
        con = self.console
        while True:
            tag = secrets.token_hex(4)
            con.skip()
            con.sendline(f"printf '%s%s\\n' WV{tag} S")
            try:
                con.expect(rf"WV{tag}S\r?\n".encode(), 5)
                con.expect(PROMPT, 10)
                return
            except ConsoleTimeout:
                if time.monotonic() > deadline:
                    raise

    def reboot(self, timeout: float = BOOT_TIMEOUT) -> None:
        """``reboot`` the guest (same QEMU process, same overlay, so changes
        persist) and wait as ``boot`` does."""
        self.reboot_with("reboot", timeout)

    def reboot_with(self, command: str, timeout: float = BOOT_TIMEOUT) -> None:
        """Type ``command``, which ends in a reboot (``reboot``,
        ``sysupgrade``...), at the prompt and wait as ``boot`` does."""
        self.console.skip()
        self.console.sendline(command)
        self.boot(timeout)

    def shutdown(self, timeout: float = 120.0) -> None:
        """Clean ``poweroff`` and wait for QEMU to exit."""
        if not self.alive():
            return
        self.console.sendline("sync; poweroff")
        assert self._proc is not None
        try:
            self._proc.wait(timeout)
        except subprocess.TimeoutExpired:
            raise HarnessError(f"{self.name} did not power off") from None
        self._close_files()

    def kill(self) -> None:
        """Stop QEMU now (the overlay is left; ``Lab`` deletes it)."""
        if self._proc is not None and self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait()
        self._close_files()

    def _close_files(self) -> None:
        if self._proc is not None:
            for stream in (self._proc.stdin, self._proc.stdout):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass
        if self._log is not None:
            self._log.close()
            self._log = None
        pidfile = self.rundir / f"{self.name}.pid"
        pidfile.unlink(missing_ok=True)


def _mac_byte(name: str) -> int:
    return hashlib.sha256(name.encode()).digest()[0]


def _qemu_img(*args: str) -> None:
    subprocess.run(["qemu-img", *args], check=True)


def _image_format(path: Path) -> str:
    return "qcow2" if path.suffix == ".qcow2" else "raw"


# ---------------------------------------------------------------- prepared images

# Guest-side setup of the non-router VMs, baked into cached overlays so that
# scenarios do not repeat package installs. The router is never prepared: it
# always boots the pristine base image.

LANHOST_ADDRESS: Final = "192.168.1.10"
LANHOST_FILE: Final = "/www/wv-test.txt"
LANHOST_FILE_TEXT: Final = "wireview lanhost ok\n"
CLIENT_LAN: Final = "192.168.99.1"

# 25.12 stores the LAN address as CIDR with no netmask option, 24.10 as
# address + netmask; CIDR without netmask works on both.
_LANHOST_RECIPE: Final[tuple[str, ...]] = (
    f"uci set network.lan.ipaddr={LANHOST_ADDRESS}/24",
    "uci -q delete network.lan.netmask || true",
    "uci set network.lan.gateway=192.168.1.1",
    "uci add_list network.lan.dns=192.168.1.1",
    "uci set dhcp.lan.ignore=1",
    "uci commit",
    f"printf '{LANHOST_FILE_TEXT.strip()}\\n' >{LANHOST_FILE}",
)


def _client_recipe(version: str) -> tuple[str, ...]:
    install = (
        "apk update && apk add wireguard-tools"
        if version.startswith("25.")
        else "opkg update && opkg install wireguard-tools"
    )
    return (
        f"uci set network.lan.ipaddr={CLIENT_LAN}/24",
        "uci -q delete network.lan.netmask || true",
        "uci commit network",
        "/etc/init.d/network reload",
        _WAIT_WAN_UP,
        install,
        "wg --version",
        "modprobe wireguard",
    )


_IFACE_UP: Final = "ubus call network.interface.{} status | grep -q '\"up\": true'"
_WAIT_WAN_UP: Final = (
    "i=0; until " + _IFACE_UP.format("wan") + " || [ $i -gt 60 ]; "
    "do i=$((i+1)); sleep 1; done; " + _IFACE_UP.format("wan")
)


def wait_iface_up(vm: VM, iface: str, timeout: float = 60.0) -> None:
    """Wait until netifd reports logical interface ``iface`` up."""
    vm.console.wait_for(_IFACE_UP.format(shlex.quote(iface)), timeout, 1.0)


def prepared_image(version: str, role: str, recipe: Sequence[str]) -> Path:
    """A cached qcow2 (backed by the base image) with ``recipe`` already run.

    The file name carries a hash of the recipe, so changing the recipe makes
    a new one. Built by booting a private VM with user networking, running
    each command (all must exit 0) and powering off cleanly.
    """
    base = fetch_image(version)
    key = hashlib.sha256("\n".join([version, *recipe]).encode()).hexdigest()[:12]
    target = CACHE_DIR / f"prep-{version}-{role}-{key}.qcow2"
    with _cache_lock():
        if not target.exists():
            _build_prepared(version, role, recipe, base, target)
    return target


def _build_prepared(
    version: str, role: str, recipe: Sequence[str], base: Path, target: Path
) -> None:
    for stale in CACHE_DIR.glob(f"prep-{version}-{role}-*.qcow2"):
        stale.chmod(0o644)
        stale.unlink()
    with Lab(version) as lab:
        vm = lab.vm(
            f"prep-{role}",
            [Nic(Unplugged()), Nic(UserNet())],
            backing=base,
        )
        vm.boot()
        for command in recipe:
            vm.console.ok(command, timeout=600)
        vm.shutdown()
        part = target.with_name(target.name + ".part")
        shutil.move(vm.overlay, part)
        part.chmod(0o444)
        part.rename(target)


# ---------------------------------------------------------------- lab

_SignalHandler: TypeAlias = (
    Callable[[int, types.FrameType | None], object] | int | signal.Handlers | None
)


class Lab:
    """Owns one test's VMs, their overlays and console logs.

    ``with Lab("24.10.8") as lab:`` creates ``tests/.cache/run/<id>/``; on
    exit every VM is killed and the directory removed. SIGTERM and SIGHUP are
    turned into ``SystemExit`` while the lab is open so cleanup still runs;
    Ctrl-C reaches the QEMU children directly (same process group) and the
    Python side unwinds through ``KeyboardInterrupt``.
    """

    def __init__(self, version: str) -> None:
        if version not in IMAGE_SHA256:
            raise HarnessError(f"unknown release {version!r}")
        self.version = version
        self.vms: list[VM] = []
        self.dir = RUN_DIR / f"{os.getpid()}-{secrets.token_hex(3)}"
        self._old_handlers: dict[int, _SignalHandler] = {}

    def __enter__(self) -> Self:
        # Labs opened by concurrent threads: another thread's reap must not
        # see this directory before its owner file exists.
        with _runs_lock:
            reap_stale_runs()
            self.dir.mkdir(parents=True)
            (self.dir / "owner").write_text(f"{os.getpid()}\n")
        if threading.current_thread() is threading.main_thread():
            for signum in (signal.SIGTERM, signal.SIGHUP):
                self._old_handlers[signum] = signal.signal(signum, _exit_on_signal)
        _open_labs.add(self)
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: types.TracebackType | None,
    ) -> None:
        self.close(keep_logs=exc_type is not None)

    def close(self, keep_logs: bool = False) -> None:
        """Kill every VM and delete the run directory. With ``keep_logs``
        the console logs (QEMU's stderr included) are moved to
        ``tests/.cache/logs/<run id>/`` first; the newest 10 runs are kept."""
        for vm in reversed(self.vms):
            vm.kill()
        self.vms.clear()
        if keep_logs and self.dir.exists():
            dest = LOG_DIR / self.dir.name
            dest.mkdir(parents=True, exist_ok=True)
            for log in self.dir.glob("*.log"):
                shutil.move(log, dest / log.name)
            runs = sorted(LOG_DIR.iterdir(), key=lambda p: p.stat().st_mtime)
            for old in runs[:-10]:
                shutil.rmtree(old, ignore_errors=True)
            print(f"qemu.py: console logs kept in {dest}", file=sys.stderr)
        shutil.rmtree(self.dir, ignore_errors=True)
        for signum, handler in self._old_handlers.items():
            signal.signal(signum, handler)
        self._old_handlers.clear()
        _open_labs.discard(self)

    # -- generic

    def vm(
        self,
        name: str,
        nics: Sequence[Nic],
        backing: Path | None = None,
        memory_mb: int = 256,
    ) -> VM:
        """A VM on a fresh overlay of ``backing`` (default: the base image).
        Not started; call ``boot()``."""
        machine = VM(
            name,
            self.version,
            nics,
            self.dir,
            backing or fetch_image(self.version),
            memory_mb,
        )
        self.vms.append(machine)
        return machine

    def link(self) -> Link:
        return Link((free_udp_port(), free_udp_port()))

    # -- the test topology: router, LAN host, client

    def router(
        self,
        lan: Link | None = None,
        wan: UserNet | None = None,
        boot: bool = True,
    ) -> VM:
        """Factory-fresh router: eth0 = LAN (``lan`` side 0, else unplugged),
        eth1 = WAN (``wan``, default ``UserNet()`` with no forwards)."""
        nics = [
            Nic(lan, 0) if lan else Nic(Unplugged()),
            Nic(wan or UserNet()),
        ]
        machine = self.vm("router", nics)
        if boot:
            machine.boot()
        return machine

    def lanhost(self, lan: Link, boot: bool = True) -> VM:
        """LAN host at ``LANHOST_ADDRESS`` (gateway 192.168.1.1, no DHCP
        server), stock uhttpd serving ``LANHOST_FILE`` on port 80."""
        image = prepared_image(self.version, "lanhost", _LANHOST_RECIPE)
        machine = self.vm("lanhost", [Nic(lan, 1)], backing=image)
        if boot:
            machine.boot()
        return machine

    def client(self, wan: UserNet | None = None, boot: bool = True) -> VM:
        """WireGuard client: wireguard-tools installed, own LAN renumbered to
        ``CLIENT_LAN`` and unplugged, WAN on its own user network where the
        host (and so the router's forwarded port) is 10.0.2.2."""
        image = prepared_image(self.version, "client", _client_recipe(self.version))
        machine = self.vm(
            "client", [Nic(Unplugged()), Nic(wan or UserNet())], backing=image
        )
        if boot:
            machine.boot()
        return machine


_open_labs: set[Lab] = set()
_runs_lock = threading.Lock()


def _exit_on_signal(signum: int, frame: types.FrameType | None) -> NoReturn:
    raise SystemExit(128 + signum)


@atexit.register
def _close_open_labs() -> None:
    for lab in list(_open_labs):
        lab.close()


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _is_qemu(pid: int) -> bool:
    found = subprocess.run(
        ["ps", "-p", str(pid), "-o", "comm="], capture_output=True, text=True
    )
    return "qemu-system" in found.stdout


def reap_stale_runs() -> None:
    """Kill QEMUs and delete run directories left by a harness process that
    died without cleaning up (for example after SIGKILL)."""
    if not RUN_DIR.exists():
        return
    for rundir in RUN_DIR.iterdir():
        owner_file = rundir / "owner"
        try:
            owner = int(owner_file.read_text())
        except (OSError, ValueError):
            owner = 0
        if owner and _pid_alive(owner):
            continue
        for pidfile in rundir.glob("*.pid"):
            try:
                pid = int(pidfile.read_text())
            except (OSError, ValueError):
                continue
            if _pid_alive(pid) and _is_qemu(pid):
                os.kill(pid, signal.SIGKILL)
        shutil.rmtree(rundir, ignore_errors=True)


def wipe_cache() -> None:
    """Delete everything under tests/.cache (images are re-downloaded)."""
    reap_stale_runs()
    if CACHE_DIR.exists():
        for path in CACHE_DIR.rglob("*"):
            path.chmod(0o755 if path.is_dir() else 0o644)
        shutil.rmtree(CACHE_DIR)


# ---------------------------------------------------------------- guest test setup
# Test-only changes to a guest's environment; the product scripts are not
# touched and keep full certificate checks.

def trust_ca(vm: VM, pem: bytes, name: str = "wv-test-ca") -> None:
    """Make ``vm`` trust a test CA for ``uclient-fetch`` and ``curl``.

    ``uclient-fetch`` (and ``curl --capath``) read every
    ``/etc/ssl/certs/*.crt``; plain ``curl`` reads only
    ``ca-certificates.crt``, so the CA goes in both places.
    """
    path = f"/etc/ssl/certs/{name}.crt"
    vm.console.put_file(pem, path)
    vm.console.ok(f"cat {shlex.quote(path)} >>/etc/ssl/certs/ca-certificates.crt")


def override_hosts(vm: VM, entries: Mapping[str, str]) -> None:
    """Resolve each name in ``entries`` to its address on ``vm``.

    Appends to /etc/hosts, which ``uclient-fetch`` and ``curl`` read at
    once, then restarts dnsmasq, which reads it only at start and is what
    the DDNS scripts query (BusyBox ``nslookup`` to 127.0.0.1). AAAA
    queries for these names are still forwarded upstream.
    """
    con = vm.console
    for name, address in entries.items():
        line = f"{address} {name}"
        con.ok(f"printf '%s\\n' {shlex.quote(line)} >>/etc/hosts")
    con.ok("/etc/init.d/dnsmasq restart >/dev/null 2>&1")
    con.wait_for(_DNS_UP, 60, 1.0)


# ---------------------------------------------------------------- WireGuard client


@dataclasses.dataclass(frozen=True)
class WgConfig:
    """The parts of a wg-quick style config the client needs."""

    private_key: str
    addresses: tuple[str, ...]
    dns: tuple[str, ...]
    peer_public_key: str
    allowed_ips: tuple[str, ...]
    endpoint: str
    keepalive: int | None

    @classmethod
    def parse(cls, text: str) -> WgConfig:
        section = ""
        values: dict[tuple[str, str], str] = {}
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1].lower()
                continue
            key, sep, value = line.partition("=")
            if not sep:
                raise HarnessError(f"bad config line: {raw_line!r}")
            values[(section, key.strip().lower())] = value.strip()

        def get(sec: str, key: str) -> str:
            return values.get((sec, key), "")

        def items(sec: str, key: str) -> tuple[str, ...]:
            return tuple(x.strip() for x in get(sec, key).split(",") if x.strip())

        keepalive = get("peer", "persistentkeepalive")
        return cls(
            private_key=get("interface", "privatekey"),
            addresses=items("interface", "address"),
            dns=items("interface", "dns"),
            peer_public_key=get("peer", "publickey"),
            allowed_ips=items("peer", "allowedips"),
            endpoint=get("peer", "endpoint"),
            keepalive=int(keepalive) if keepalive else None,
        )


def wg_up(client: VM, config: WgConfig, endpoint: str | None = None) -> None:
    """Bring up kernel WireGuard ``wg0`` on ``client`` from ``config``.

    ``endpoint`` replaces the config's Endpoint (the client reaches the router
    only at 10.0.2.2:<forwarded port>). IPv4 AllowedIPs become routes via
    wg0; a 0.0.0.0/0 becomes 0.0.0.0/1 + 128.0.0.0/1, which leaves the
    client's own default route and its on-link path to 10.0.2.2 in place.
    DNS is not applied; that is up to the scenario.
    """
    con = client.console
    peer = endpoint or config.endpoint
    lines = [
        "[Interface]",
        f"PrivateKey = {config.private_key}",
        "",
        "[Peer]",
        f"PublicKey = {config.peer_public_key}",
        f"AllowedIPs = {', '.join(config.allowed_ips)}",
        f"Endpoint = {peer}",
    ]
    if config.keepalive is not None:
        lines.append(f"PersistentKeepalive = {config.keepalive}")
    con.put_file(("\n".join(lines) + "\n").encode(), "/tmp/wg0.conf", 0o600)
    con.run("ip link del wg0 2>/dev/null")
    con.ok("ip link add wg0 type wireguard")
    con.ok("wg setconf wg0 /tmp/wg0.conf")
    for address in config.addresses:
        if ":" not in address:
            con.ok(f"ip -4 addr add {shlex.quote(address)} dev wg0")
    con.ok("ip link set wg0 up")
    for prefix in config.allowed_ips:
        if ":" in prefix:
            continue
        targets = ["0.0.0.0/1", "128.0.0.0/1"] if prefix == "0.0.0.0/0" else [prefix]
        for target in targets:
            con.ok(f"ip -4 route replace {shlex.quote(target)} dev wg0")


def wg_handshake_age(client: VM) -> int | None:
    """Seconds since wg0's latest handshake on ``client``, None if never."""
    out = client.console.ok("wg show wg0 latest-handshakes").split()
    if len(out) < 2 or out[1] == "0":
        return None
    now = int(client.console.ok("date +%s").strip())
    return now - int(out[1])


# ---------------------------------------------------------------- QR codes

_LIGHT_HALVES: Final[dict[str, tuple[bool, bool]]] = {
    "\u2588": (True, True),  # full block: both halves light
    "\u2580": (True, False),  # upper half block
    "\u2584": (False, True),  # lower half block
    " ": (False, False),
}


def qr_blocks(console_bytes: bytes) -> list[list[str]]:
    """Every QR-looking block in the console output: runs of 10+ equally long
    lines made only of the four characters ``qrencode -t ansiutf8`` uses.
    Indentation is dropped (qrencode's own margin is light, never spaces)."""
    text = strip_ansi(console_bytes.decode("utf-8", "replace")).replace("\r", "")
    blocks: list[list[str]] = []
    current: list[str] = []
    for raw_line in text.split("\n"):
        line = raw_line.strip(" ")
        is_qr = (
            len(line) >= 21
            and set(line) <= set(_LIGHT_HALVES)
            and "\u2588" in line
        )
        if is_qr and (not current or len(line) == len(current[0])):
            current.append(line)
            continue
        if len(current) >= 10:
            blocks.append(current)
        current = [line] if is_qr else []
    if len(current) >= 10:
        blocks.append(current)
    return blocks


def qr_bitmap(block: Sequence[str]) -> list[list[bool]]:
    """Rows of modules (True = dark) from ansiutf8 lines (two rows each)."""
    rows: list[list[bool]] = []
    for line in block:
        halves = [_LIGHT_HALVES[ch] for ch in line]
        rows.append([not top for top, _ in halves])
        rows.append([not bottom for _, bottom in halves])
    return rows


def _png(rows: Sequence[Sequence[bool]], scale: int, quiet: int) -> bytes:
    width = len(rows[0]) + 2 * quiet
    height = len(rows) + 2 * quiet
    light_row = [True] * width
    raw = bytearray()
    for y in range(height):
        inner = y - quiet
        if 0 <= inner < len(rows):
            pixels = [True] * quiet + [not d for d in rows[inner]] + [True] * quiet
        else:
            pixels = light_row
        line = b"\x00" + bytes(255 if p else 0 for p in pixels for _ in range(scale))
        raw += line * scale

    def chunk(kind: bytes, body: bytes) -> bytes:
        return (
            struct.pack(">I", len(body))
            + kind
            + body
            + struct.pack(">I", zlib.crc32(kind + body))
        )

    header = struct.pack(">IIBBBBB", width * scale, height * scale, 8, 0, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", header)
        + chunk(b"IDAT", zlib.compress(bytes(raw)))
        + chunk(b"IEND", b"")
    )


def decode_qr(console_bytes: bytes, workdir: Path | None = None) -> str:
    """Decode the last QR code printed in ``console_bytes`` with zbarimg.

    Returns the encoded text exactly (no trailing newline added).
    """
    blocks = qr_blocks(console_bytes)
    if not blocks:
        raise HarnessError("no QR code found in the console output")
    png = _png(qr_bitmap(blocks[-1]), scale=4, quiet=4)
    folder = workdir or RUN_DIR
    folder.mkdir(parents=True, exist_ok=True)
    image = folder / f"qr-{secrets.token_hex(4)}.png"
    image.write_bytes(png)
    try:
        found = subprocess.run(
            ["zbarimg", "--quiet", "--raw", "-Sbinary", str(image)],
            capture_output=True,
            timeout=60,
        )
    finally:
        image.unlink(missing_ok=True)
    if found.returncode != 0:
        raise HarnessError(f"zbarimg could not decode the QR: {found.stderr!r}")
    # With -Sbinary zbarimg (0.23.95) writes the data and nothing else; a
    # final newline in the output belongs to the encoded text.
    return found.stdout.decode("utf-8")

