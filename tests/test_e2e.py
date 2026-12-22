#!/usr/bin/env python3
"""End-to-end tests of wg-install.sh in QEMU.

Every scenario boots the official, factory-fresh x86-64 image of each release
as the router, copies ``wg-install.sh`` and ``wg-clients-install.sh`` into
``/tmp`` side by side (as the one-line install leaves them), and drives the
installer by typing at the serial console as a person would. Clients connect
with the config decoded from the QR code captured off the router's terminal.

Usage::

    python3 tests/test_e2e.py                     # everything, both releases
    python3 tests/test_e2e.py -r 25.12 -s ddns    # one scenario on 25.12.7
    python3 tests/test_e2e.py -s unit             # tests/unit.sh under BusyBox ash
    python3 tests/test_e2e.py --list              # scenario ids and titles

Prints one PASS / FAIL / SKIP line per scenario and release as each finishes,
then a summary table; exits 1 if any scenario failed. On a failure the console
logs of that scenario's VMs (and the DDNS mock's request log) are kept under
``tests/.cache/logs/e2e-<time>/`` and the path is printed.

Standard library only. Needs what ``qemu.py`` needs (qemu, zbarimg) and
internet access for the routers' package installs.
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import ipaddress
import json
import re
import shlex
import shutil
import signal
import sys
import tempfile
import threading
import time
import traceback
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Final, Literal

TESTS_DIR: Final = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS_DIR))

import qemu  # noqa: E402
from mock_ddns import CloudflareRecordSeed, MockConfig, MockDdns  # noqa: E402

ROOT: Final = TESTS_DIR.parent
INSTALLER: Final = "/tmp/wg.sh"
PAGE_SCRIPT: Final = "/tmp/wg-clients-install.sh"
PAGE_FILES: Final = (
    "/www/luci-static/resources/view/wg-clients.js",
    "/usr/share/luci/menu.d/luci-app-wg-clients.json",
    "/usr/share/rpcd/acl.d/luci-app-wg-clients.json",
    "/lib/upgrade/keep.d/luci-app-wg-clients",
)
LANHOST_URL: Final = f"http://{qemu.LANHOST_ADDRESS}{qemu.LANHOST_FILE.removeprefix('/www')}"
INTERNET_NAME: Final = "downloads.openwrt.org"

PROMPT_TIMEOUT: Final = 180.0  # phase 1 work between two prompts
APPLY_TIMEOUT: Final = 900.0  # package installs, DDNS waits, network restart

# Prompts as wg-install.sh prints them; group 1 is the default shown, if any.
PORT: Final = r"WireGuard UDP port \[(\d*)\]: "
SUBNET: Final = r"VPN subnet \[([^\]]*)\]: "
MODE: Final = r"or only home network traffic \(home\) \[(\w+)\]: "
LAN_CLASH: Final = r"Add your home network to every client profile\? \[(Y/n|y/N)\]: "
CLIENT: Final = r"First client name \[([^\]]*)\]: "
DDNS: Final = r"DDNS: choose 1, 2, 3 or 4 \[(\d)\]: "
LOOKUP: Final = r"Look up your public IP address at \S+\? \[Y/n\]: "
ADDRESS: Final = r"Address clients connect to(?: \[([^\]]*)\])?: "
APPLY: Final = r"Apply\? \[Y/n\]: "
ACTION: Final = r"Choose 1, 2, 3 or 4 \[1\]: "
RETRY: Final = r"Choose 1, 2 or 3 \[1\]: "
DUCK_NAME: Final = r"DuckDNS subdomain \(the part before \.duckdns\.org\)(?: \[([^\]]*)\])?: "
DUCK_TOKEN: Final = r"DuckDNS token(?: \(Enter keeps the current one\))?: "
CF_HOST: Final = r"Cloudflare hostname, such as vpn\.example\.com(?: \[([^\]]*)\])?: "
CF_ZONE: Final = r"Cloudflare zone \[([^\]]*)\]: "
CF_TOKEN: Final = r"Cloudflare API token(?: \(Enter keeps the current one\))?: "

# A stock router's LAN, 192.168.1.0/24, as the two halves the installer offers
# to list in client profiles, and what its summary says about them.
LAN_HALVES: Final = "192.168.1.0/25, 192.168.1.128/25"
HALVES_LINE: Final = f"  - Client profiles also list {LAN_HALVES}, so home devices stay reachable from networks on the same range"
NEW_QR_NOTE: Final = "  - Note: devices already set up keep working, and need a new QR code to get this change"

# The DDNS mock's answers (MockConfig defaults) and the test's own values.
MOCK_PUBLIC_IP: Final = MockConfig().public_ip
DUCK_DOMAIN: Final = MockConfig().duckdns_domain
DUCK_HOST: Final = f"{DUCK_DOMAIN}.duckdns.org"
DUCK_TOKEN_OK: Final = MockConfig().duckdns_token
DUCK_TOKEN_NEW: Final = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
DUCK_TOKEN_BAD: Final = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
CF_HOSTNAME: Final = "vpn.example.com"
CF_TOKEN_OK: Final = MockConfig().cloudflare_token
CF_TOKEN_NEW: Final = "Second-mock-cloudflare-token-1111111111111"
CF_TOKEN_BAD: Final = "WrongWrongWrongWrongWrongWrongWrongWrong42"
WRONG_DNS_IP: Final = "198.51.100.99"
PROVIDER_HOSTS: Final = ("www.duckdns.org", "api.cloudflare.com", "checkip.amazonaws.com")

Status = Literal["PASS", "FAIL", "SKIP"]


# ---------------------------------------------------------------- results


class Failed(Exception):
    """A check of a scenario did not hold."""


class Skipped(Exception):
    """A scenario cannot run here (the reason is the message)."""


def check(condition: bool, message: str) -> None:
    if not condition:
        raise Failed(message)


def check_in(text: str, needle: str, where: str = "installer output") -> None:
    if needle not in text:
        raise Failed(f"{where} lacks {needle!r}; last output:\n{tail(text)}")


def check_not_in(text: str, needle: str, where: str = "installer output") -> None:
    if needle in text:
        raise Failed(f"{where} unexpectedly contains {needle!r}")


def tail(text: str, lines: int = 25) -> str:
    return "\n".join(text.rstrip("\n").split("\n")[-lines:])


@dataclasses.dataclass
class Outcome:
    scenario: str
    version: str
    status: Status
    reason: str
    seconds: float
    notes: list[str]
    logs: Path | None


_print_lock = threading.Lock()


def say(text: str) -> None:
    with _print_lock:
        print(text, flush=True)


# ---------------------------------------------------------------- per-run context


class Ctx:
    """One scenario on one release: its log folder, notes and labs."""

    def __init__(self, scenario: str, version: str, log_root: Path) -> None:
        self.scenario = scenario
        self.version = version
        self.log_dir = log_root / f"{scenario}-{version}"
        self.notes: list[str] = []
        self.kept_logs = False

    @property
    def apk(self) -> bool:
        return self.version.startswith("25.")

    def note(self, text: str) -> None:
        self.notes.append(text)

    @contextlib.contextmanager
    def lab(self, tag: str) -> Iterator[Lab]:
        """A ``qemu.Lab`` whose console logs (and mock logs) are copied to
        this run's log folder if the body raises."""
        lab = Lab(self.version)
        lab.__enter__()
        try:
            yield lab
        except BaseException:
            dest = self.log_dir / tag
            dest.mkdir(parents=True, exist_ok=True)
            for log in lab.dir.glob("*.log"):
                shutil.copy2(log, dest / log.name)
            for index, mock in enumerate(lab.mocks):
                (dest / f"mock{index}-requests.json").write_text(
                    json.dumps(mock.requests(), indent=1)
                )
                (dest / f"mock{index}-state.json").write_text(
                    json.dumps(mock.state(), indent=1)
                )
            self.kept_logs = True
            raise
        finally:
            for mock in lab.mocks:
                mock.stop()
            lab.close()


class Lab(qemu.Lab):
    """``qemu.Lab`` that also owns the DDNS mocks started for it."""

    def __init__(self, version: str) -> None:
        super().__init__(version)
        self.mocks: list[MockDdns] = []
        self._tmp: list[tempfile.TemporaryDirectory[str]] = []

    def mock(self, config: MockConfig | None = None) -> MockDdns:
        # Not under the run directory: qemu.reap_stale_runs owns that tree.
        tmp = tempfile.TemporaryDirectory(prefix="wv-mock-")
        self._tmp.append(tmp)
        mock = MockDdns(Path(tmp.name), config or MockConfig())
        mock.start()
        self.mocks.append(mock)
        return mock

    def close(self, keep_logs: bool = False) -> None:
        super().close(keep_logs)
        for tmp in self._tmp:
            tmp.cleanup()
        self._tmp.clear()


_port_lock = threading.Lock()
_ports_given: set[int] = set()


def host_udp_port() -> int:
    """A free host UDP port not handed to another concurrent scenario."""
    with _port_lock:
        while True:
            port = qemu.free_udp_port()
            if port not in _ports_given:
                _ports_given.add(port)
                return port


# ---------------------------------------------------------------- rigs


@dataclasses.dataclass
class Rig:
    """The VMs of one test: router, optional LAN host and client, optional mock."""

    router: qemu.VM
    lanhost: qemu.VM | None
    client: qemu.VM | None
    hport: int  # host UDP port forwarded to the router's WireGuard port
    mock: MockDdns | None
    wan_prefix: str  # first three octets of the router's WAN network

    @property
    def con(self) -> qemu.Console:
        return self.router.console


def make_rig(
    lab: Lab,
    *,
    wg_port: int = qemu.WG_PORT,
    lanhost: bool = False,
    client: bool = False,
    wan_net: str = "10.0.2.0/24",
    mock: MockDdns | None = None,
    page_beside: bool = True,
) -> Rig:
    """Boot a router (and optionally a LAN host and a client) in parallel,
    copy the installer (and, with ``page_beside``, the page script next to
    it) onto the router and, with a mock, point the providers' names at it
    and trust its CA."""
    prefix = wan_net.split("/", 1)[0].rsplit(".", 1)[0]
    hport = host_udp_port()
    guestfwds: tuple[qemu.GuestFwd, ...] = ()
    if mock is not None:
        guestfwds = (qemu.GuestFwd(f"{prefix}.100", 443, mock.https_port),)
    wan = qemu.UserNet(net=wan_net, udp_forwards=((hport, wg_port),), guestfwds=guestfwds)
    link = lab.link() if lanhost else None
    router = lab.router(lan=link, wan=wan, boot=False)
    lan_vm = lab.lanhost(link, boot=False) if link is not None else None
    client_vm = lab.client(boot=False) if client else None
    machines = [vm for vm in (router, lan_vm, client_vm) if vm is not None]
    for vm in machines:
        vm.start()
    for vm in machines:
        vm.boot()
    rig = Rig(router, lan_vm, client_vm, hport, mock, prefix)
    copy_scripts(router, page_beside)
    wait_dnsmasq(router)
    if mock is not None:
        qemu.trust_ca(router, mock.ca_cert_path.read_bytes())
        qemu.override_hosts(router, {name: f"{prefix}.100" for name in PROVIDER_HOSTS})
    return rig


def copy_scripts(router: qemu.VM, page_beside: bool = True) -> None:
    router.console.put_file((ROOT / "wg-install.sh").read_bytes(), INSTALLER)
    if page_beside:
        router.console.put_file((ROOT / "wg-clients-install.sh").read_bytes(), PAGE_SCRIPT)


def wait_dnsmasq(router: qemu.VM, lan_prefix: str = "192.168.1") -> None:
    """Wait for the dnsmasq that serves DHCP on the router's LAN. dnsmasq
    starts before the LAN is up and is restarted a few seconds after it, as
    it is after a change of the LAN address; an installer started in between
    finds UDP port 53 free and no resolver for its package downloads."""
    router.console.wait_for(
        f"logread | grep -qF 'DHCP, IP range {lan_prefix}.' && netstat -lnu | grep -q '127.0.0.1:53 '",
        60, 1.0,
    )


def set_host(rig: Rig, name: str, address: str) -> None:
    """Make ``name`` resolve to ``address`` on the router (replacing an
    earlier override); dnsmasq is restarted by ``override_hosts``."""
    pattern = re.escape(f" {name}").replace("/", r"\/")
    rig.con.ok(f"sed -i {shlex.quote(f'/{pattern}$/d')} /etc/hosts")
    qemu.override_hosts(rig.router, {name: address})


# ---------------------------------------------------------------- the installer at the console


class Installer:
    """One run of the installer, typed at the router's console."""

    def __init__(self, rig: Rig, args: str = "", command: str | None = None) -> None:
        self.con = rig.con
        self.con.skip()
        self.mark = self.con.mark()
        line = command if command is not None else f"sh {INSTALLER} {args}".rstrip()
        self.con.sendline(f"{line}; echo WVEXIT $?")
        self.status: int | None = None

    @property
    def raw(self) -> bytes:
        return self.con.since(self.mark)

    @property
    def text(self) -> str:
        return qemu.strip_ansi(self.raw.decode("utf-8", "replace")).replace("\r", "")

    def expect(self, pattern: str, timeout: float = PROMPT_TIMEOUT) -> re.Match[bytes]:
        """Wait for ``pattern``; fail if the installer exits first."""
        regex = re.compile(f"(?:{pattern})|WVEXIT (?P<wvexit>\\d+)\r\n".encode())
        try:
            found = self.con.expect(regex, timeout)
        except qemu.ConsoleTimeout:
            raise Failed(
                f"no {pattern!r} within {timeout:.0f}s; last output:\n{tail(self.text)}"
            ) from None
        if found.group("wvexit") is not None:
            self.status = int(found.group("wvexit"))
            self.con.expect(qemu.PROMPT)
            raise Failed(
                f"installer exited {self.status} before {pattern!r}; last output:\n"
                f"{tail(self.text)}"
            )
        return found

    def answer(
        self, pattern: str, reply: str, timeout: float = PROMPT_TIMEOUT
    ) -> str | None:
        """Wait for a prompt, type ``reply`` and Enter; return the default
        the prompt showed (its group 1), if it has one."""
        found = self.expect(pattern, timeout)
        self.con.sendline(reply)
        default = found.group(1) if found.re.groups > 1 else None
        return default.decode() if default is not None else None

    def refused(self, pattern: str, reply: str, message: str) -> None:
        """Type a bad ``reply`` at the prompt; the installer must print
        ``message``. The next ``answer``/``refused`` with the same pattern
        proves the question is asked again."""
        self.answer(pattern, reply)
        self.expect(re.escape(message))

    def finish(self, timeout: float = APPLY_TIMEOUT) -> int:
        """Wait for the installer to exit; return its status."""
        try:
            found = self.con.expect(rb"WVEXIT (\d+)\r\n", timeout)
        except qemu.ConsoleTimeout:
            raise Failed(
                f"installer still running after {timeout:.0f}s; last output:\n"
                f"{tail(self.text)}"
            ) from None
        self.con.expect(qemu.PROMPT)
        self.status = int(found.group(1))
        return self.status


def expect_exit(run: Installer, status: int, timeout: float = APPLY_TIMEOUT) -> str:
    got = run.finish(timeout)
    if got != status:
        log = run.con.run("grep -i -e error -e fail -e 'not permitted' /tmp/wg-install.log | tail -n 10").output
        raise Failed(f"installer exited {got}, expected {status}; last output:\n{tail(run.text)}\nerrors in /tmp/wg-install.log:\n{log}")
    return run.text


def answer_basics(
    run: Installer, mode: str = "", client: str = "", lan_clash: str = ""
) -> str | None:
    """Answer a first install's questions up to the client name, on a LAN in
    a common range; return the default the home network question showed
    (``Y/n`` or ``y/N``)."""
    run.answer(PORT, "")
    run.answer(SUBNET, "")
    run.answer(MODE, mode)
    hint = run.answer(LAN_CLASH, lan_clash)
    run.answer(CLIENT, client)
    return hint


def no_lan_clash_question(run: Installer) -> None:
    """The home network question must not be asked: the next prompt has to be
    the client name, which is left for the caller to answer."""
    # The lookahead finds the client name prompt without moving past it.
    found = run.expect(f"(?P<asked>{LAN_CLASH})|(?={CLIENT})")
    check(
        found.group("asked") is None,
        f"the home network question was asked where it must not be; last output:\n{tail(run.text)}",
    )


def private_wan_endpoint(run: Installer, address: str = "10.0.2.2") -> None:
    """A person behind QEMU's NAT: no lookup, types the address clients use."""
    run.answer(LOOKUP, "n")
    run.answer(ADDRESS, address)


def plain_install(rig: Rig, mode: str = "", lan_clash: str = "") -> Installer:
    """A first install with every default and no DDNS; the person declines
    the public IP lookup and types 10.0.2.2 (where the client finds the
    router's forwarded port). ``lan_clash`` is typed at the home network
    question."""
    run = Installer(rig)
    answer_basics(run, mode, lan_clash=lan_clash)
    run.answer(DDNS, "")
    private_wan_endpoint(run)
    run.answer(APPLY, "")
    text = expect_exit(run, 0)
    check_in(text, "is up and listening on UDP port")
    return run


def rerun_defaults(
    rig: Rig, ddns_kind: str | None = None, lan_clash: str | None = "", client: str = ""
) -> Installer:
    """Run again, choose "Run setup again" and press Enter at every question.
    ``lan_clash`` is typed at the home network question; None means that
    question must not be asked. ``client`` is typed at the client name."""
    run = Installer(rig)
    run.answer(ACTION, "1")
    run.answer(PORT, "")
    run.answer(MODE, "")
    if lan_clash is None:
        no_lan_clash_question(run)
    else:
        run.answer(LAN_CLASH, lan_clash)
    run.answer(CLIENT, client)
    run.answer(DDNS, "")
    if ddns_kind == "duckdns":
        run.answer(DUCK_NAME, "")
        run.answer(DUCK_TOKEN, "")
    elif ddns_kind == "cloudflare":
        run.answer(CF_HOST, "")
        run.answer(CF_ZONE, "")
        run.answer(CF_TOKEN, "")
    else:
        run.answer(ADDRESS, "")
    run.answer(APPLY, "")
    return run


def duckdns_install(rig: Rig, token: str = DUCK_TOKEN_OK) -> Installer:
    """First install with DuckDNS (the mock accepts ``DUCK_TOKEN_OK``)."""
    run = Installer(rig)
    answer_basics(run)
    run.answer(DDNS, "1")
    run.answer(DUCK_NAME, DUCK_DOMAIN)
    run.answer(DUCK_TOKEN, token)
    run.answer(APPLY, "")
    return run


# ---------------------------------------------------------------- looking at the router


def uci_get(vm: qemu.VM, key: str) -> str:
    result = vm.console.run(f"uci -q get {shlex.quote(key)}")
    return result.output.strip() if result.status == 0 else ""


def uci_has(vm: qemu.VM, key: str) -> bool:
    return vm.console.run(f"uci -q get {shlex.quote(key)} >/dev/null").status == 0


def sections_of_type(vm: qemu.VM, config: str, kind: str) -> list[str]:
    out = vm.console.ok(
        f"uci -q -X show {config} | sed -n 's/^{config}\\.\\([^.=]*\\)={kind}$/\\1/p'"
    )
    return out.split()


def peer_of(vm: qemu.VM, iface: str, name: str) -> str:
    for sid in sections_of_type(vm, "network", f"wireguard_{iface}"):
        if uci_get(vm, f"network.{sid}.description") == name:
            return sid
    raise Failed(f"no client {name!r} on {iface}")


def wan_ip(vm: qemu.VM) -> str:
    return vm.console.ok(
        '( . /lib/functions/network.sh; network_get_ipaddr x wan; echo "$x" )'
    ).strip()


def lan_interface(vm: qemu.VM) -> ipaddress.IPv4Interface:
    address = uci_get(vm, "network.lan.ipaddr")
    if "/" not in address:
        address += "/" + (uci_get(vm, "network.lan.netmask") or "24")
    return ipaddress.IPv4Interface(address)


def expected_config(vm: qemu.VM, iface: str, name: str) -> str:
    """The client config as the LuCI page's buildConfig() builds it,
    computed here from the router's UCI state."""
    sid = peer_of(vm, iface, name)
    con = vm.console
    server_pub = con.ok(
        f"uci -q get network.{iface}.private_key | wg pubkey"
    ).strip()
    addresses = uci_get(vm, f"network.{iface}.addresses").split()
    vpn = next(
        ipaddress.IPv4Interface(a) for a in addresses
        if "/" in a and int(a.split("/")[1]) < 31
    )
    lan = lan_interface(vm)
    endpoint = uci_get(vm, f"network.{iface}.client_endpoint")
    if not endpoint:
        for ddns_sid in sections_of_type(vm, "ddns", "service"):
            host = uci_get(vm, f"ddns.{ddns_sid}.lookup_host")
            if uci_get(vm, f"ddns.{ddns_sid}.enabled") == "1" and host:
                endpoint = host
                break
    if not endpoint:
        endpoint = wan_ip(vm)
    port = uci_get(vm, f"network.{iface}.listen_port") or "51820"
    if not re.search(r":\d+$", endpoint):
        endpoint = f"{endpoint}:{port}"
    dns = uci_get(vm, f"network.{iface}.client_dns") or str(vpn.ip) or str(lan.ip)
    home = uci_get(vm, f"network.{iface}.client_home_only") == "1"
    allowed = f"{lan.network}, {vpn.network}" if home else "0.0.0.0/0, ::/0"
    # Extra addresses are appended as stored, or not at all when they hold
    # anything but digits, ".", "/", "," and spaces.
    extra = uci_get(vm, f"network.{iface}.client_extra_ips")
    if re.fullmatch(r"[0-9./, ]+", extra):
        allowed += f", {extra}"
    psk = uci_get(vm, f"network.{sid}.preshared_key")
    lines = [
        "[Interface]",
        f"PrivateKey = {uci_get(vm, f'network.{sid}.private_key')}",
        "Address = " + ", ".join(uci_get(vm, f"network.{sid}.allowed_ips").split()),
        *([f"DNS = {dns}"] if dns else []),
        "",
        "[Peer]",
        f"PublicKey = {server_pub}",
        *([f"PresharedKey = {psk}"] if psk else []),
        f"AllowedIPs = {allowed}",
        f"Endpoint = {endpoint}",
        "PersistentKeepalive = 25",
        "",
    ]
    return "\n".join(lines)


def check_qr(run: Installer, rig: Rig, iface: str, name: str) -> str:
    """Decode the QR on screen; it must equal the expected config exactly."""
    try:
        decoded = qemu.decode_qr(run.raw)
    except qemu.HarnessError as err:
        raise Failed(f"QR code: {err}") from None
    expected = expected_config(rig.router, iface, name)
    check(
        decoded == expected,
        f"QR config differs from what the LuCI page builds:\n--- decoded\n{decoded}--- expected\n{expected}",
    )
    return decoded


def config_hashes(vm: qemu.VM) -> dict[str, str]:
    """SHA-256 of every file in /etc/config (hidden ones included)."""
    out = vm.console.ok("cd /etc/config && sha256sum $(ls -A); cd /")
    hashes: dict[str, str] = {}
    for line in out.splitlines():
        digest, _, name = line.partition("  ")
        if name:
            hashes[name] = digest
    return hashes


def diff_hashes(before: Mapping[str, str], after: Mapping[str, str]) -> list[str]:
    changed = [n for n in before if n in after and before[n] != after[n]]
    gone = [n for n in before if n not in after]
    new = [n for n in after if n not in before]
    return [f"changed {n}" for n in changed] + [f"missing {n}" for n in gone] + [
        f"new {n}" for n in new
    ]


def uci_show(vm: qemu.VM, config: str) -> list[str]:
    result = vm.console.run(f"uci -q show {config}")
    return result.output.splitlines() if result.status == 0 else []


def config_blocks(vm: qemu.VM, path: str, keep: Callable[[str], bool]) -> str:
    """The ``config ...`` blocks of a UCI file whose header line ``keep``
    accepts, exactly as stored (for byte comparisons)."""
    text = vm.console.ok(f"cat {shlex.quote(path)}")
    blocks: list[list[str]] = []
    taking = False
    for line in text.split("\n"):
        if line.startswith("config "):
            taking = keep(line)
            if taking:
                blocks.append([])
        if taking:
            blocks[-1].append(line)
    # The blank lines between sections belong to no section.
    return "\n\n".join("\n".join(block).rstrip("\n") for block in blocks)


def ddns_updater_running(vm: qemu.VM) -> bool:
    out = vm.console.ok("ps w | grep '[d]ynamic_dns_updater.*wgi_ddns' || true")
    return bool(out.strip())


def updater_starts(vm: qemu.VM, seconds: int) -> bool:
    for _ in range(seconds):
        if ddns_updater_running(vm):
            return True
        time.sleep(1)
    return False


def no_updater_left(vm: qemu.VM, when: str) -> None:
    # A stopping updater gets time to exit, and a hotplug event time to start
    # one again; then none may be seen for 5 s.
    time.sleep(10)
    for _ in range(5):
        check(not ddns_updater_running(vm), f"a dynamic_dns_updater for wgi_ddns is running after {when}")
        time.sleep(1)


def iface_known(vm: qemu.VM, iface: str) -> bool:
    return vm.console.run(f"ubus call network.interface.{iface} status >/dev/null 2>&1").status == 0


def iface_up(vm: qemu.VM, iface: str) -> bool:
    return vm.console.run(
        f"ubus call network.interface.{iface} status | grep -q '\"up\": true'"
    ).status == 0


def pkg_installed(ctx: Ctx, vm: qemu.VM, name: str) -> bool:
    if ctx.apk:
        return vm.console.run(f"apk info -e {name} >/dev/null 2>&1").status == 0
    out = vm.console.ok("opkg list-installed")
    return any(line.split(" ", 1)[0] == name for line in out.splitlines())


def pkg_install(ctx: Ctx, vm: qemu.VM, *names: str) -> None:
    joined = " ".join(names)
    command = (
        f"apk update >/dev/null && apk add {joined} >/dev/null"
        if ctx.apk
        else f"opkg update >/dev/null && opkg install {joined} >/dev/null"
    )
    vm.console.ok(command, timeout=600)


def page_installed(vm: qemu.VM) -> bool:
    return vm.console.run(" && ".join(f"[ -f {p} ]" for p in PAGE_FILES)).status == 0


def page_absent(vm: qemu.VM) -> bool:
    return vm.console.run(" && ".join(f"[ ! -e {p} ]" for p in PAGE_FILES)).status == 0


def transfer(vm: qemu.VM, iface: str, peer_pub: str) -> tuple[int, int]:
    """(received, sent) bytes of one peer on the router."""
    for line in vm.console.ok(f"wg show {iface} transfer").splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[0] == peer_pub:
            return int(fields[1]), int(fields[2])
    raise Failed(f"peer {peer_pub} not in wg show {iface}")


# ---------------------------------------------------------------- the client side


def connect(rig: Rig, config_text: str) -> qemu.WgConfig:
    """Bring the client's tunnel up from the decoded config; the endpoint is
    replaced by 10.0.2.2:<forwarded port>, where the client finds the router."""
    check(rig.client is not None, "rig has no client")
    assert rig.client is not None
    config = qemu.WgConfig.parse(config_text)
    qemu.wg_up(rig.client, config, f"10.0.2.2:{rig.hport}")
    return config


def ping(vm: qemu.VM, address: str, timeout: float = 60.0) -> None:
    """The first packets after a handshake can be lost: retry."""
    try:
        vm.console.wait_for(f"ping -c 1 -W 2 {address} >/dev/null", timeout, 1.0)
    except qemu.CommandError:
        raise Failed(f"{vm.name} cannot ping {address} within {timeout:.0f}s") from None


def fetch_lanhost(vm: qemu.VM) -> None:
    result = vm.console.run(f"wget -q -T 10 -O - {LANHOST_URL}", 30)
    check(
        result.status == 0 and result.output == qemu.LANHOST_FILE_TEXT,
        f"fetching {LANHOST_URL} through the tunnel failed: {result.output!r}",
    )


def resolve_via(vm: qemu.VM, server: str) -> str:
    """Resolve INTERNET_NAME at ``server``; return its first IPv4 address.
    The interface events of an install restart the router's dnsmasq a few
    seconds after the installer exits, and queries are refused meanwhile:
    retry for 30 s."""
    deadline = time.monotonic() + 30.0
    while True:
        result = vm.console.run(f"nslookup {INTERNET_NAME} {server}", 30)
        for match in re.finditer(r"^Address(?: \d+)?:\s*(\d+\.\d+\.\d+\.\d+)\s*$", result.output, re.M):
            if match.group(1) != server:
                return match.group(1)
        if time.monotonic() > deadline:
            raise Failed(f"DNS through the tunnel ({server}) did not resolve {INTERNET_NAME}:\n{result.output}")
        time.sleep(1.0)


def route_dev(vm: qemu.VM, address: str) -> str:
    # 25.12's iproute2 colours its output on a terminal.
    out = qemu.strip_ansi(vm.console.ok(f"ip -4 route get {address}"))
    found = re.search(r"\bdev (\S+)", out)
    return found.group(1) if found else ""


# ---------------------------------------------------------------- scenarios


def full_tunnel(ctx: Ctx) -> None:
    """Fresh install, full tunnel: handshake, router, LAN, DNS, internet."""
    with ctx.lab("main") as lab:
        rig = make_rig(lab, lanhost=True, client=True)
        run = Installer(rig)
        check(answer_basics(run) == "Y/n", "the home network question does not default to yes on a first install")
        run.answer(DDNS, "")
        private_wan_endpoint(run)
        run.answer(APPLY, "")
        run.expect(re.escape("Restarting the network so it loads WireGuard"), APPLY_TIMEOUT)
        began = time.monotonic()
        run.expect(r"is up and listening on UDP port \d+\.", 120)
        ctx.note(f"wg0 up {time.monotonic() - began:.1f} s after the network restart began (the installer waits up to 60 s)")
        text = expect_exit(run, 0)
        for line in (
            "Your home network 192.168.1.0/24 uses a range many other networks use too.",
            f"Listing your home network in client profiles as {LAN_HALVES} keeps it reachable.",
            "Details: https://github.com/harshyadav-bd/wireview-openwrt#networks-on-the-same-range-as-your-home",
            HALVES_LINE,
            "Install packages: luci-proto-wireguard wireguard-tools qrencode",
            "Restarting the network so it loads WireGuard",
            "wg0 is up and listening on UDP port 51820.",
            "Done. Log out of LuCI, log back in, then open VPN > WireGuard Clients.",
            "Your router's WAN address 10.0.2.15 is private",
            "forward UDP port 51820 to 10.0.2.15",
            'Scan this with the WireGuard app for client "phone":',
        ):
            check_in(text, line)
        # Nothing was set up before, so there is nothing to tell existing devices.
        for line in (NEW_QR_NOTE, "Client profiles now use", "Nothing answers DNS"):
            check_not_in(text, line)
        width = re.search(r"needs (?:a terminal at least )?(\d+) columns", text)
        check(width is not None, "no line saying how many columns the QR code needs")
        assert width is not None
        ctx.note(f"QR width line: {width.group(0)}")
        check(page_installed(rig.router), "the LuCI page files are missing")
        check(uci_get(rig.router, "network.wg0.client_extra_ips") == LAN_HALVES, "client_extra_ips does not hold the two halves of the LAN")
        check(uci_get(rig.router, "network.wg0.client_dns") == "10.9.0.1", "client_dns is not the router's VPN address")
        decoded = check_qr(run, rig, "wg0", "phone")
        for line in (
            "Address = 10.9.0.2/32",
            "DNS = 10.9.0.1",
            f"AllowedIPs = 0.0.0.0/0, ::/0, {LAN_HALVES}",
            "Endpoint = 10.0.2.2:51820",
            "PersistentKeepalive = 25",
        ):
            check_in(decoded, line, "decoded QR config")
        check(uci_get(rig.router, "wg_installer.main.iface") == "wg0", "state file lacks iface wg0")
        check(rig.con.ok("uci changes").strip() == "", "uncommitted UCI changes left")
        mode = rig.con.ok("ls -l /etc/wg-installer/backups/*.tar.gz").split()[0]
        check(mode == "-rw-------", f"backup mode is {mode}, expected 600")

        config = connect(rig, decoded)
        client = rig.client
        assert client is not None
        ping(client, "10.9.0.1")
        age = qemu.wg_handshake_age(client)
        check(age is not None, "no handshake")
        fetch_lanhost(client)
        dns = config.dns[0]
        address = resolve_via(client, dns)
        check(route_dev(client, address) == "wg0", f"{address} is not routed through wg0")
        client_pub = uci_get(rig.router, f"network.{peer_of(rig.router, 'wg0', 'phone')}.public_key")
        sent_before = transfer(rig.router, "wg0", client_pub)[1]
        result = client.console.run(f"wget -q -T 20 -O /dev/null http://{INTERNET_NAME}/", 60)
        check(result.status == 0, f"fetching http://{INTERNET_NAME}/ through the tunnel failed: {result.output}")
        sent_after = transfer(rig.router, "wg0", client_pub)[1]
        check(
            sent_after - sent_before > 1000,
            f"the router sent only {sent_after - sent_before} bytes to the client during an internet fetch",
        )


def second_run(ctx: Ctx) -> None:
    """Second run: /etc/config byte-identical, same keys, client still
    connected. Then runs on what an earlier version of the installer left,
    with the home network added, and with values chosen under Client settings."""
    with ctx.lab("main") as lab:
        rig = make_rig(lab, client=True)
        first = plain_install(rig)
        first_qr = check_qr(first, rig, "wg0", "phone")
        connect(rig, first_qr)
        client = rig.client
        assert client is not None
        ping(client, "10.9.0.1")
        sid = peer_of(rig.router, "wg0", "phone")
        keys = (
            uci_get(rig.router, "network.wg0.private_key"),
            uci_get(rig.router, f"network.{sid}.private_key"),
        )
        before = config_hashes(rig.router)

        run = rerun_defaults(rig)
        text = expect_exit(run, 0)
        for line in (
            "VPN subnet: 10.9.0.0/24 (kept, because existing clients use it)",
            "Update WireGuard interface wg0",
            'Keep client "phone" (10.9.0.2/32)',
            "wg0 is up and listening on UDP port 51820.",
        ):
            check_in(text, line)
        check_not_in(text, "existing clients stop working")
        check_not_in(text, NEW_QR_NOTE)
        check_not_in(text, "Install packages:")
        after = config_hashes(rig.router)
        check(before == after, "/etc/config changed on the second run: " + ", ".join(diff_hashes(before, after)))
        sid_after = peer_of(rig.router, "wg0", "phone")
        check(
            (uci_get(rig.router, "network.wg0.private_key"), uci_get(rig.router, f"network.{sid_after}.private_key")) == keys,
            "keys changed on the second run",
        )
        check(len(sections_of_type(rig.router, "network", "wireguard_wg0")) == 1, "a duplicate client was added")
        second_qr = check_qr(run, rig, "wg0", "phone")
        check(second_qr == first_qr, "the second run shows a different QR config")
        # The client keeps its tunnel as it was: no re-import.
        ping(client, "10.9.0.1")
        age = qemu.wg_handshake_age(client)
        check(age is not None and age < 180, f"no recent handshake after the second run (age {age})")

        # What an earlier version of the installer left: no extra addresses,
        # and the router's LAN address as the DNS server of client profiles.
        rig.con.ok("uci delete network.wg0.client_extra_ips && uci set network.wg0.client_dns=192.168.1.1 && uci commit network")
        run = Installer(rig)
        run.answer(ACTION, "1")
        run.answer(PORT, "")
        run.answer(MODE, "")
        check(run.answer(LAN_CLASH, "") == "y/N", "with nothing stored, the home network question does not default to no")
        run.answer(CLIENT, "")
        run.answer(DDNS, "")
        run.answer(ADDRESS, "")
        run.answer(APPLY, "")
        text = expect_exit(run, 0)
        check_in(text, "Client profiles now use 10.9.0.1 for DNS instead of 192.168.1.1; devices already set up keep working.")
        for line in ("Client profiles also list", "Client profiles no longer list", NEW_QR_NOTE):
            check_not_in(text, line)
        check(not uci_has(rig.router, "network.wg0.client_extra_ips"), "client_extra_ips was stored although the answer was no")
        check(uci_get(rig.router, "network.wg0.client_dns") == "10.9.0.1", "client_dns did not move to the router's VPN address")

        # Yes on a later run: stored, and existing devices are told what they need.
        run = rerun_defaults(rig, lan_clash="y")
        text = expect_exit(run, 0)
        check_in(text, f"{HALVES_LINE}\n{NEW_QR_NOTE}\n")
        check_not_in(text, "Client profiles now use")
        check(uci_get(rig.router, "network.wg0.client_extra_ips") == LAN_HALVES, "client_extra_ips does not hold the two halves of the LAN")
        # The client, still on its first profile, works as before, also with
        # the DNS server older profiles name.
        ping(client, "10.9.0.1")
        resolve_via(client, "192.168.1.1")

        # No on a later run: removed again, and existing devices are told.
        run = rerun_defaults(rig, lan_clash="n")
        text = expect_exit(run, 0)
        check_in(text, f"  - Client profiles no longer list {LAN_HALVES}\n{NEW_QR_NOTE}\n")
        check(not uci_has(rig.router, "network.wg0.client_extra_ips"), "client_extra_ips is still stored although the answer was no")

        # A new port cuts existing devices off, so the summary must not also
        # say that they keep working. Declined at the last question.
        run = Installer(rig)
        run.answer(ACTION, "1")
        run.answer(PORT, "51821")
        run.answer(MODE, "")
        run.answer(LAN_CLASH, "y")
        run.answer(CLIENT, "")
        run.answer(DDNS, "")
        run.answer(ADDRESS, "")
        run.answer(APPLY, "n")
        text = expect_exit(run, 0)
        check_in(text, HALVES_LINE)
        check_in(text, "  - Note: existing clients stop working until they scan a new QR code")
        check_not_in(text, NEW_QR_NOTE)
        check_in(text, "Nothing was changed.")
        check(not uci_has(rig.router, "network.wg0.client_extra_ips"), "a declined run stored client_extra_ips")

        # Values chosen under Client settings are kept, without a question.
        rig.con.ok("uci set network.wg0.client_extra_ips=192.168.1.10/32 && uci set network.wg0.client_dns=9.9.9.9 && uci commit network")
        run = rerun_defaults(rig, lan_clash=None)
        text = expect_exit(run, 0)
        check_in(text, "Client profiles also list 192.168.1.10/32 (set under Client settings in LuCI; kept).")
        for line in ("so home devices stay reachable", "Client profiles no longer list", NEW_QR_NOTE, "Client profiles now use", "Nothing answers DNS"):
            check_not_in(text, line)
        check(uci_get(rig.router, "network.wg0.client_extra_ips") == "192.168.1.10/32", "the extra addresses chosen under Client settings were not kept")
        check(uci_get(rig.router, "network.wg0.client_dns") == "9.9.9.9", "the DNS server chosen under Client settings was not kept")
        decoded = check_qr(run, rig, "wg0", "phone")
        for line in ("DNS = 9.9.9.9\n", "AllowedIPs = 0.0.0.0/0, ::/0, 192.168.1.10/32\n"):
            check_in(decoded, line, "decoded QR config")

        # A client added on a later run connects at once, and the interface is
        # not restarted for it, which would drop the clients already connected.
        ifindex = rig.con.ok("cat /sys/class/net/wg0/ifindex")
        run = rerun_defaults(rig, lan_clash=None, client="laptop")
        text = expect_exit(run, 0)
        check_in(text, 'Add client "laptop" (10.9.0.3/32)')
        laptop_pub = uci_get(rig.router, f"network.{peer_of(rig.router, 'wg0', 'laptop')}.public_key")
        check(laptop_pub in rig.con.ok("wg show wg0 peers").split(), "the new client is not a peer of the running interface")
        check(rig.con.ok("cat /sys/class/net/wg0/ifindex") == ifindex, "wg0 was restarted to add a client")
        connect(rig, check_qr(run, rig, "wg0", "laptop"))
        ping(client, "10.9.0.1")


def home_only(ctx: Ctx) -> None:
    """Home only: the LAN through the tunnel, the internet not. The page
    script is not copied beside the installer, so it is downloaded from the
    published repository and checked against the pinned hash."""
    with ctx.lab("main") as lab:
        rig = make_rig(lab, lanhost=True, client=True, page_beside=False)
        check(rig.con.run(f"[ ! -e {PAGE_SCRIPT} ]").status == 0, "the page script is beside the installer")
        run = plain_install(rig, mode="home")
        check_not_in(run.text, "Could not download the LuCI page.")
        check_not_in(run.text, "does not match the version this installer expects")
        check_in(run.text, "Done. Log out of LuCI, log back in, then open VPN > WireGuard Clients.")
        check(page_installed(rig.router), "the downloaded LuCI page was not installed")
        decoded = check_qr(run, rig, "wg0", "phone")
        check_in(decoded, f"AllowedIPs = 192.168.1.0/24, 10.9.0.0/24, {LAN_HALVES}", "decoded QR config")
        check(uci_get(rig.router, "network.wg0.client_home_only") == "1", "client_home_only is not 1")
        check_in(run.text, "Clients send only home network traffic through the VPN")
        config = connect(rig, decoded)
        client = rig.client
        assert client is not None
        ping(client, "10.9.0.1")
        fetch_lanhost(client)
        address = resolve_via(client, config.dns[0])
        dev = route_dev(client, address)
        check(dev not in ("", "wg0"), f"{address} (internet) is routed through {dev!r}, not the client's own connection")
        result = client.console.run(f"wget -q -T 20 -O /dev/null http://{INTERNET_NAME}/", 60)
        check(result.status == 0, f"the client lost its own internet access: {result.output}")


def foreign_blocks(rig: Rig) -> tuple[str, str]:
    text = config_blocks(
        rig.router,
        "/etc/config/network",
        lambda header: header in ("config interface 'wg0'",) or header.startswith("config wireguard_wg0"),
    )
    digest = rig.con.ok(
        "awk '/^config /{k=($0==\"config interface \\047wg0\\047\" || $2==\"wireguard_wg0\")} k' "
        "/etc/config/network | sha256sum"
    ).split()[0]
    return text, digest


def foreign_wg0(ctx: Ctx) -> None:
    """A foreign wg0 is left byte-identical and up; the installer takes wg1,
    another port and another subnet."""
    with ctx.lab("main") as lab:
        rig = make_rig(lab, wg_port=51821, client=True)
        con = rig.con
        pkg_install(ctx, rig.router, "wireguard-tools")
        con.ok(
            "uci set network.wg0=interface && uci set network.wg0.proto=wireguard && "
            "uci set network.wg0.private_key=\"$(wg genkey)\" && uci set network.wg0.listen_port=51820 && "
            "uci add_list network.wg0.addresses=10.9.0.1/24 && "
            "p=$(uci add network wireguard_wg0) && uci set network.$p.description=someone && "
            "uci set network.$p.public_key=\"$(wg genkey | wg pubkey)\" && "
            "uci add_list network.$p.allowed_ips=10.9.0.2/32 && uci commit network"
        )
        con.ok("/etc/init.d/network restart", 120)
        qemu.wait_iface_up(rig.router, "wg0", 90)
        blocks_before, digest_before = foreign_blocks(rig)
        check("10.9.0.1/24" in blocks_before, f"foreign wg0 block not found:\n{blocks_before}")

        run = Installer(rig)
        check(run.answer(PORT, "") == "51821", "the default port is not the next free one (51821)")
        check(run.answer(SUBNET, "") == "10.9.1.0/24", "the default subnet did not move past wg0's")
        run.answer(MODE, "")
        run.answer(LAN_CLASH, "")
        run.answer(CLIENT, "")
        run.answer(DDNS, "")
        private_wan_endpoint(run)
        run.answer(APPLY, "")
        text = expect_exit(run, 0)
        for line in (
            "Found WireGuard interfaces this installer did not create; they will not be changed: wg0",
            "10.9.0.0/24 is already used on this router.",
            "Create WireGuard interface wg1: UDP port 51821, address 10.9.1.1/24",
            "Left untouched: wg0",
            "wg1 is up and listening on UDP port 51821.",
        ):
            check_in(text, line)
        blocks_after, digest_after = foreign_blocks(rig)
        check(
            digest_after == digest_before,
            f"foreign wg0's config changed:\n--- before\n{blocks_before}\n--- after\n{blocks_after}",
        )
        check(iface_up(rig.router, "wg0"), "foreign wg0 is no longer up")
        check(con.ok("wg show wg0 listen-port").strip() == "51820", "foreign wg0 no longer listens on 51820")
        check(uci_get(rig.router, "wg_installer.main.iface") == "wg1", "state file does not record wg1")
        check(
            "wg1" in uci_get(rig.router, "firewall.wgi_zone.network").split()
            and "wg0" not in uci_get(rig.router, "firewall.wgi_zone.network").split(),
            "the installer's zone does not hold exactly wg1",
        )
        decoded = check_qr(run, rig, "wg1", "phone")
        check_in(decoded, "Endpoint = 10.0.2.2:51821", "decoded QR config")
        connect(rig, decoded)
        assert rig.client is not None
        ping(rig.client, "10.9.1.1")


def subnet_clash(ctx: Ctx) -> None:
    """LAN on 10.9.0.1/24: the default subnet moves; clashing entries are refused."""
    with ctx.lab("main") as lab:
        rig = make_rig(lab)
        con = rig.con
        # 25.12 stores the LAN as CIDR, 24.10 as ipaddr plus netmask.
        lan = "10.9.0.1/24" if ctx.apk else "10.9.0.1"
        con.ok(f"uci set network.lan.ipaddr={lan} && uci commit network && /etc/init.d/network reload")
        con.wait_for("ip -4 addr show br-lan | grep -q 'inet 10.9.0.1/24'", 60, 1.0)
        wait_dnsmasq(rig.router, "10.9.0")

        run = Installer(rig)
        run.answer(PORT, "")
        message = "Enter a private network from /16 to /30, such as 10.9.0.0/24, that no address or route here uses."
        for bad in ("10.9.0.0/24", "10.9.0.128/25", "10.9.0.0/16", "10.0.0.0/16"):
            run.refused(SUBNET, bad, message)
        default = run.answer(SUBNET, "")
        check(default == "10.9.1.0/24", f"default subnet is {default}, expected 10.9.1.0/24")
        run.answer(MODE, "")
        # 10.9.0.0/24 is not a range many networks use.
        no_lan_clash_question(run)
        run.answer(CLIENT, "")
        run.answer(DDNS, "")
        private_wan_endpoint(run)
        run.answer(APPLY, "")
        text = expect_exit(run, 0)
        check_in(text, "10.9.0.0/24 is already used on this router.")
        check_in(text, "wg0 is up and listening on UDP port 51820.")
        check_not_in(text, "Client profiles also list")
        check(uci_get(rig.router, "network.wg0.addresses") == "10.9.1.1/24", "wg0 is not on 10.9.1.1/24")
        check(not uci_has(rig.router, "network.wg0.client_extra_ips"), "client_extra_ips is stored for a LAN outside the common ranges")
        decoded = check_qr(run, rig, "wg0", "phone")
        check_in(decoded, "Address = 10.9.1.2/32", "decoded QR config")
        check_in(decoded, "DNS = 10.9.1.1", "decoded QR config")


def lan_clash_case(ctx: Ctx) -> None:
    """The client's own network uses the home LAN's range: home devices
    answer only once its profile lists the home network, or the one device,
    as extra addresses."""
    with ctx.lab("same-range") as lab:
        rig = make_rig(lab, lanhost=True, client=True)
        client = rig.client
        assert client is not None
        # The client's image stores its LAN as CIDR on both releases. Its LAN
        # port has carrier although nothing is plugged in, so the route exists.
        client.console.ok("uci set network.lan.ipaddr=192.168.1.50/24 && uci commit network && /etc/init.d/network reload")
        client.console.wait_for("ip -4 addr show br-lan | grep -q 'inet 192.168.1.50/24'", 60, 1.0)

        # Declined: the client's own network hides the home LAN, but not DNS.
        run = plain_install(rig, lan_clash="n")
        decoded = check_qr(run, rig, "wg0", "phone")
        check_in(decoded, "AllowedIPs = 0.0.0.0/0, ::/0\n", "decoded QR config")
        config = connect(rig, decoded)
        ping(client, "10.9.0.1")
        dev = route_dev(client, qemu.LANHOST_ADDRESS)
        check(dev == "br-lan", f"{qemu.LANHOST_ADDRESS} is routed through {dev!r}, not the client's own network")
        result = client.console.run(f"wget -q -T 5 -O - {LANHOST_URL}", 30)
        check(result.status != 0, "the LAN host answered a client whose own network uses its range")
        dns = config.dns[0]
        check(route_dev(client, dns) == "wg0", f"the profile's DNS server {dns} is not routed through wg0")
        resolve_via(client, dns)

        # Accepted on a later run: each half beats the client's own /24.
        run = rerun_defaults(rig, lan_clash="y")
        expect_exit(run, 0)
        decoded = check_qr(run, rig, "wg0", "phone")
        check_in(decoded, f"AllowedIPs = 0.0.0.0/0, ::/0, {LAN_HALVES}\n", "decoded QR config")
        config = connect(rig, decoded)
        ping(client, "10.9.0.1")
        fetch_lanhost(client)
        address = resolve_via(client, config.dns[0])
        check(route_dev(client, address) == "wg0", f"{address} is not routed through wg0")
        result = client.console.run(f"wget -q -T 20 -O /dev/null http://{INTERNET_NAME}/", 60)
        check(result.status == 0, f"fetching http://{INTERNET_NAME}/ through the tunnel failed: {result.output}")

        # One device chosen under Client settings: kept, and only it is reachable.
        rig.con.ok(f"uci set network.wg0.client_extra_ips={qemu.LANHOST_ADDRESS}/32 && uci commit network")
        run = rerun_defaults(rig, lan_clash=None)
        expect_exit(run, 0)
        decoded = check_qr(run, rig, "wg0", "phone")
        check_in(decoded, f"AllowedIPs = 0.0.0.0/0, ::/0, {qemu.LANHOST_ADDRESS}/32\n", "decoded QR config")
        connect(rig, decoded)
        ping(client, "10.9.0.1")
        fetch_lanhost(client)
        dev = route_dev(client, "192.168.1.20")
        check(dev == "br-lan", f"192.168.1.20, which the profile does not list, is routed through {dev!r}")


def lan_only_dns_case(ctx: Ctx) -> None:
    """dnsmasq answers only on the LAN: nothing answers DNS on the router's
    VPN address, so client profiles keep its LAN address."""
    with ctx.lab("lan-only-dns") as lab:
        rig = make_rig(lab)
        con = rig.con
        con.ok("uci add_list dhcp.@dnsmasq[0].interface=lan && uci commit dhcp")
        con.ok("/etc/init.d/dnsmasq restart >/dev/null 2>&1")
        # The router's own lookups, for the package downloads, go through it.
        con.wait_for("netstat -lnu | grep -q '127.0.0.1:53 '", 60, 1.0)
        run = plain_install(rig)
        check(con.run("netstat -lnu | grep -q ' 10.9.0.1:53 '").status != 0, "dnsmasq answers on 10.9.0.1 although it was limited to the LAN")
        check_in(run.text, "Nothing answers DNS on 10.9.0.1, so client profiles use 192.168.1.1 for DNS.")
        check(uci_get(rig.router, "network.wg0.client_dns") == "192.168.1.1", "client_dns is not the router's LAN address")
        check(con.ok("uci changes").strip() == "", "uncommitted UCI changes left")
        decoded = check_qr(run, rig, "wg0", "phone")
        check_in(decoded, "DNS = 192.168.1.1\n", "decoded QR config")


def lan_clash(ctx: Ctx) -> None:
    """A client on a network with the home LAN's range; DNS when nothing
    answers on the VPN address."""
    in_parallel(ctx, {"same-range": lambda: lan_clash_case(ctx), "lan-only-dns": lambda: lan_only_dns_case(ctx)})


def wan_case(ctx: Ctx, kind: str) -> None:
    net = {"private": "10.0.2.0/24", "cgnat": "100.64.0.0/24", "public": "203.0.113.0/24"}[kind]
    with ctx.lab(kind) as lab:
        mock = lab.mock()
        rig = make_rig(lab, wan_net=net, mock=mock)
        wan = f"{rig.wan_prefix}.15"
        run = Installer(rig)
        answer_basics(run)
        run.answer(DDNS, "")
        if kind == "public":
            run.answer(APPLY, "")
        else:
            run.answer(LOOKUP, "")
            check(run.answer(ADDRESS, "") == MOCK_PUBLIC_IP, "the looked-up IP is not offered as the default")
            run.answer(APPLY, "")
        text = expect_exit(run, 0)
        check_in(text, "wg0 is up and listening on UDP port 51820.")
        lookups = [r for r in mock.requests() if r["route"] == "checkip"]
        private_line = f"Your router's WAN address {wan} is private: it sits behind another router or modem."
        cgnat_line = f"Your router's WAN address {wan} is in 100.64.0.0/10: your provider uses CGNAT."
        if kind == "public":
            check_in(text, f"Clients will connect to {wan}.")
            for line in ("is private", "CGNAT", "port-forwarding-and-cgnat", "Look up your public IP"):
                check_not_in(text, line)
            check(not lookups, "the public IP was looked up for a public WAN")
            check(not uci_has(rig.router, "network.wg0.client_endpoint"), "client_endpoint is set for a public WAN")
        else:
            check(len(lookups) == 1, f"{len(lookups)} public IP lookups reached checkip, expected 1")
            check_in(text, f"Your public IP address is {MOCK_PUBLIC_IP}.")
            check(uci_get(rig.router, "network.wg0.client_endpoint") == MOCK_PUBLIC_IP, "client_endpoint is not the looked-up IP")
            if kind == "private":
                check_in(text, private_line)
                check_in(text, f"On that modem, forward UDP port 51820 to {wan}")
                check_not_in(text, "CGNAT")
            else:
                check_in(text, cgnat_line)
                check_in(text, "Port forwarding cannot work behind CGNAT.")
                check_not_in(text, "forward UDP port")
        decoded = check_qr(run, rig, "wg0", "phone")
        endpoint = wan if kind == "public" else MOCK_PUBLIC_IP
        check_in(decoded, f"Endpoint = {endpoint}:51820", "decoded QR config")


def wan_kinds(ctx: Ctx) -> None:
    """WAN private (with the public IP lookup), CGNAT and public."""
    in_parallel(ctx, {kind: (lambda k=kind: wan_case(ctx, k)) for kind in ("private", "cgnat", "public")})


HOSTILE_DUCK_NAMES: Final = ("x'; reboot; '", "$(reboot)", "WGTEST", "wg test")
HOSTILE_DUCK_TOKENS: Final = ("1111'$(reboot)", "`reboot`", "abc;reboot", "11 22")
HOSTILE_CF_HOSTS: Final = ("vpn.example.com'; reboot #", "$(reboot).example.com", "vpn.example.com;x", "VPN.example.com")
HOSTILE_CF_ZONES: Final = ("example.com';x", "other.com", "$(id)")
HOSTILE_CF_TOKENS: Final = ("tok'en", "a b", "x$(reboot)", "a;b|c")


def no_hostile_input_anywhere(rig: Rig, inputs: Sequence[str]) -> None:
    """None of the refused strings reached UCI or the provider."""
    for value in inputs:
        found = rig.con.run(f"grep -rlF -- {shlex.quote(value)} /etc/config /tmp/.uci 2>/dev/null")
        check(found.output.strip() == "", f"refused input {value!r} reached {found.output.strip()}")
    assert rig.mock is not None
    for record in rig.mock.requests():
        blob = record["target"] + record["body"] + " ".join(record["headers"].values())
        for value in inputs:
            check(value not in blob, f"refused input {value!r} reached the provider")


def tokens_hidden(rig: Rig, text: str, tokens: Sequence[str]) -> None:
    """The log lines the installer shows after a rejection, and its own log,
    never hold a token (the terminal does echo what the person typed)."""
    start = text.find("did not accept the update")
    check(start >= 0, "no rejection was reported")
    shown = text[start : text.find("1) Try again", start)]
    check(re.search(r"\(token hidden\):\n {2,}\S", shown) is not None, "no log lines shown after the rejection")
    for token in tokens:
        check(token not in shown, "a token is visible in the log lines shown after the rejection")
        found = rig.con.run(f"grep -qF -- {shlex.quote(token)} /tmp/wg-install.log")
        check(found.status != 0, "a token was written to /tmp/wg-install.log")


def duck_updates(mock: MockDdns, token: str | None = None) -> list[str]:
    """The ``ip`` of each DuckDNS update the mock accepted (with ``token``)."""
    out: list[str] = []
    for record in mock.requests():
        if record["route"] != "duckdns.update" or record["status"] != 200:
            continue
        if token is not None and record["query"].get("token") != [token]:
            continue
        out.append(record["query"].get("ip", [""])[0])
    return out


def ddns_duckdns(ctx: Ctx) -> None:
    with ctx.lab("duckdns") as lab:
        mock = lab.mock()
        rig = make_rig(lab, mock=mock)
        set_host(rig, DUCK_HOST, WRONG_DNS_IP)

        # Run 1: hostile input refused; a rejected token, retyped; DNS not matching.
        run = Installer(rig)
        answer_basics(run)
        run.answer(DDNS, "1")
        for bad in HOSTILE_DUCK_NAMES:
            run.refused(DUCK_NAME, bad, "Use lowercase letters, digits and -, such as myhome.")
        run.answer(DUCK_NAME, DUCK_DOMAIN)
        for bad in HOSTILE_DUCK_TOKENS:
            run.refused(DUCK_TOKEN, bad, "Paste the token from duckdns.org: hex digits and -.")
        run.answer(DUCK_TOKEN, DUCK_TOKEN_BAD)
        run.answer(APPLY, "")
        run.expect(re.escape("DuckDNS did not accept the update."), APPLY_TIMEOUT)
        run.answer(RETRY, "1")
        for bad in ("$(reboot)", "abc;reboot"):
            run.refused(DUCK_TOKEN, bad, "Paste the token from duckdns.org: hex digits and -.")
        run.answer(DUCK_TOKEN, DUCK_TOKEN_OK)
        text = expect_exit(run, 0)
        check_in(text, "https://www.duckdns.org")
        check_in(text, "the DDNS updater will ask https://checkip.amazonaws.com/ for your public IP")
        check_in(text, "IP update not accepted")
        check_in(
            text,
            f"DuckDNS accepted the update to {MOCK_PUBLIC_IP}, but {DUCK_HOST} does not resolve to it yet.",
        )
        tokens_hidden(rig, text, (DUCK_TOKEN_BAD, DUCK_TOKEN_OK))
        check_in(text, "wg0 is up and listening on UDP port 51820.")
        rejected = [
            r for r in mock.requests()
            if r["route"] == "duckdns.update" and r["query"].get("token") == [DUCK_TOKEN_BAD]
        ]
        check(len(rejected) >= 1, "no update with the bad token reached DuckDNS")
        check(duck_updates(mock, DUCK_TOKEN_OK)[:1] == [MOCK_PUBLIC_IP], "no accepted update with the public IP")
        no_hostile_input_anywhere(rig, HOSTILE_DUCK_NAMES + HOSTILE_DUCK_TOKENS + ("$(reboot)", "abc;reboot"))
        for key, value in (
            ("enabled", "1"), ("service_name", "duckdns.org"), ("domain", DUCK_DOMAIN),
            ("lookup_host", DUCK_HOST), ("password", DUCK_TOKEN_OK), ("use_https", "1"),
            ("interface", "wan"), ("ip_source", "web"), ("ip_url", "https://checkip.amazonaws.com/"),
        ):
            got = uci_get(rig.router, f"ddns.wgi_ddns.{key}")
            check(got == value, f"ddns.wgi_ddns.{key} is {got!r}, expected {value!r}")
        check(uci_get(rig.router, "network.wg0.client_endpoint") == DUCK_HOST, "client_endpoint is not the DuckDNS name")
        check(uci_get(rig.router, "wg_installer.main.ddns") == "duckdns", "state does not record duckdns")
        # The network restart's hotplug restarts the updater a few seconds later.
        check(updater_starts(rig.router, 30), "no updater running for wgi_ddns 30 s after the install")
        decoded = check_qr(run, rig, "wg0", "phone")
        check_in(decoded, f"Endpoint = {DUCK_HOST}:51820", "decoded QR config")

        # Run 2: DNS now matches; a new token is typed: "working".
        set_host(rig, DUCK_HOST, MOCK_PUBLIC_IP)
        mock.configure(MockConfig(duckdns_token=DUCK_TOKEN_NEW))
        run = Installer(rig)
        run.answer(ACTION, "1")
        run.answer(PORT, "")
        run.answer(MODE, "")
        run.answer(LAN_CLASH, "")
        run.answer(CLIENT, "")
        check(run.answer(DDNS, "") == "1", "DuckDNS is not the default on the second run")
        check(run.answer(DUCK_NAME, "") == DUCK_DOMAIN, "the stored subdomain is not offered")
        run.answer(DUCK_TOKEN, DUCK_TOKEN_NEW)
        run.answer(APPLY, "")
        text = expect_exit(run, 0)
        check_in(text, f"DDNS works: {DUCK_HOST} points to {MOCK_PUBLIC_IP}.")
        check(duck_updates(mock, DUCK_TOKEN_NEW) == [MOCK_PUBLIC_IP], "the new token's update did not reach DuckDNS once")
        check(mock.state()["duckdns_ip"] == MOCK_PUBLIC_IP, "the mock did not register the public IP")

        # Run 3: a port added to the name under Client settings (the modem
        # forwards another one) is kept, and nothing is said to change.
        rig.con.ok(f"uci set network.wg0.client_endpoint={DUCK_HOST}:51999 && uci commit network")
        run = rerun_defaults(rig, "duckdns")
        text = expect_exit(run, 0)
        check_in(text, f"connect to {DUCK_HOST}:51999\n")
        check_not_in(text, "existing clients stop working")
        check(uci_get(rig.router, "network.wg0.client_endpoint") == f"{DUCK_HOST}:51999", "the port added to the DDNS name was dropped")
        check_in(check_qr(run, rig, "wg0", "phone"), f"Endpoint = {DUCK_HOST}:51999\n", "decoded QR config")


def cf_patches(mock: MockDdns) -> list[str]:
    """Authorization headers of the record updates the mock accepted."""
    return [
        r["headers"].get("authorization", "")
        for r in mock.requests()
        if r["route"] == "cloudflare.patch_dns_record" and r["status"] == 200
    ]


def ddns_cloudflare(ctx: Ctx) -> None:
    with ctx.lab("cloudflare") as lab:
        mock = lab.mock()
        rig = make_rig(lab, mock=mock)
        set_host(rig, CF_HOSTNAME, WRONG_DNS_IP)
        set_host(rig, DUCK_HOST, MOCK_PUBLIC_IP)

        # Run 1: hostile input refused; a rejected token; skip DDNS.
        run = Installer(rig)
        answer_basics(run)
        run.answer(DDNS, "2")
        for bad in HOSTILE_CF_HOSTS:
            run.refused(CF_HOST, bad, "Enter a lowercase hostname such as vpn.example.com.")
        run.answer(CF_HOST, CF_HOSTNAME)
        for bad in HOSTILE_CF_ZONES:
            run.refused(CF_ZONE, bad, f"Enter the domain {CF_HOSTNAME} belongs to, such as example.com.")
        check(run.answer(CF_ZONE, "") == "example.com", "the default zone is not example.com")
        for bad in HOSTILE_CF_TOKENS:
            run.refused(CF_TOKEN, bad, "Paste the API token: letters, digits, - and _.")
        run.answer(CF_TOKEN, CF_TOKEN_BAD)
        run.answer(APPLY, "")
        run.expect(re.escape("Cloudflare did not accept the update."), APPLY_TIMEOUT)
        run.answer(RETRY, "3")
        private_wan_endpoint(run)
        text = expect_exit(run, 0)
        check_in(text, "#cloudflare-prerequisites")
        check_in(text, "Removed the DDNS setting this installer made.")
        tokens_hidden(rig, text, (CF_TOKEN_BAD,))
        check(not uci_has(rig.router, "ddns.wgi_ddns"), "wgi_ddns left after skipping DDNS")
        check(not uci_has(rig.router, "wg_installer.main.ddns"), "state still records a DDNS provider")
        check(uci_get(rig.router, "network.wg0.client_endpoint") == "10.0.2.2", "client_endpoint is not the typed address")
        no_updater_left(rig.router, "skipping DDNS")
        check(not cf_patches(mock), "a record update reached Cloudflare with the bad token")
        no_hostile_input_anywhere(rig, HOSTILE_CF_HOSTS + HOSTILE_CF_ZONES + HOSTILE_CF_TOKENS)

        # Run 2: right token, but no A record (the record id hint); the record
        # is created, Enter keeps the token; accepted, DNS not matching.
        mock.configure(MockConfig(cloudflare_records=()))
        run = Installer(rig)
        run.answer(ACTION, "1")
        run.answer(PORT, "")
        run.answer(MODE, "")
        run.answer(LAN_CLASH, "")
        run.answer(CLIENT, "")
        run.answer(DDNS, "2")
        run.answer(CF_HOST, CF_HOSTNAME)
        run.answer(CF_ZONE, "")
        run.answer(CF_TOKEN, CF_TOKEN_OK)
        run.answer(APPLY, "")
        run.expect(re.escape(f"Cloudflare has no A record for {CF_HOSTNAME}. Create one set to DNS only, then try again."), APPLY_TIMEOUT)
        mock.configure(MockConfig())
        run.answer(RETRY, "1")
        run.answer(CF_TOKEN, "")
        text = expect_exit(run, 0)
        check_in(text, f"Cloudflare accepted the update to {MOCK_PUBLIC_IP}, but {CF_HOSTNAME} does not resolve to it yet.")
        check_in(text, "In Cloudflare the record must be set to DNS only (grey cloud), not Proxied.")
        check(cf_patches(mock) == [f"Bearer {CF_TOKEN_OK}"], "the record update did not reach Cloudflare once")
        records = mock.state()["cloudflare_zone"]["records"]
        check([r["content"] for r in records if r["name"] == CF_HOSTNAME] == [MOCK_PUBLIC_IP], "the A record was not updated")
        for key, value in (
            ("service_name", "cloudflare.com-v4"), ("username", "Bearer"), ("domain", "vpn@example.com"),
            ("lookup_host", CF_HOSTNAME), ("password", CF_TOKEN_OK), ("use_https", "1"),
        ):
            got = uci_get(rig.router, f"ddns.wgi_ddns.{key}")
            check(got == value, f"ddns.wgi_ddns.{key} is {got!r}, expected {value!r}")
        decoded = check_qr(run, rig, "wg0", "phone")
        check_in(decoded, f"Endpoint = {CF_HOSTNAME}:51820", "decoded QR config")

        # Run 3: DNS matches, a new token: "working".
        set_host(rig, CF_HOSTNAME, MOCK_PUBLIC_IP)
        mock.configure(MockConfig(cloudflare_token=CF_TOKEN_NEW))
        mock.clear_requests()
        run = Installer(rig)
        run.answer(ACTION, "1")
        run.answer(PORT, "")
        run.answer(MODE, "")
        run.answer(LAN_CLASH, "")
        run.answer(CLIENT, "")
        check(run.answer(DDNS, "") == "2", "Cloudflare is not the default on the next run")
        check(run.answer(CF_HOST, "") == CF_HOSTNAME, "the stored hostname is not offered")
        run.answer(CF_ZONE, "")
        run.answer(CF_TOKEN, CF_TOKEN_NEW)
        run.answer(APPLY, "")
        text = expect_exit(run, 0)
        check_in(text, f"DDNS works: {CF_HOSTNAME} points to {MOCK_PUBLIC_IP}.")
        check(cf_patches(mock) == [f"Bearer {CF_TOKEN_NEW}"], "the new token's update did not reach Cloudflare once")

        # Run 4: switch to DuckDNS while curl (from the Cloudflare packages) is installed.
        run = Installer(rig)
        run.answer(ACTION, "1")
        run.answer(PORT, "")
        run.answer(MODE, "")
        run.answer(LAN_CLASH, "")
        run.answer(CLIENT, "")
        run.answer(DDNS, "1")
        run.answer(DUCK_NAME, DUCK_DOMAIN)
        run.answer(DUCK_TOKEN, DUCK_TOKEN_OK)
        run.answer(APPLY, "")
        text = expect_exit(run, 0)
        check_in(text, f"DDNS works: {DUCK_HOST} points to {MOCK_PUBLIC_IP}.")
        check(rig.con.run("command -v curl").status == 0, "curl is not installed")
        check(duck_updates(mock, DUCK_TOKEN_OK) == [MOCK_PUBLIC_IP], "the DuckDNS update (via curl) did not arrive once")
        senders = [r["headers"].get("user-agent", "") for r in mock.requests() if r["route"] == "duckdns.update"]
        ctx.note(f"DuckDNS update after Cloudflare sent with User-Agent {senders[-1:]}")


def ddns_providers(ctx: Ctx) -> None:
    """DDNS against the mock: DuckDNS and Cloudflare."""
    in_parallel(ctx, {"duckdns": lambda: ddns_duckdns(ctx), "cloudflare": lambda: ddns_cloudflare(ctx)})


def ddns_settled(ctx: Ctx, rig: Rig, mock: MockDdns) -> None:
    """After a first install with matching DNS, the network restart's hotplug
    neither resends the update nor clears the marker."""
    time.sleep(15)
    sent = duck_updates(mock)
    check(len(sent) == 1, f"{len(sent)} DuckDNS updates after the first install, expected 1")
    check(rig.con.run("[ -s /var/run/ddns/wgi_ddns.update ]").status == 0, "the DDNS marker is gone")


def rollback_case(ctx: Ctx) -> None:
    with ctx.lab("rollback") as lab:
        mock = lab.mock()
        rig = make_rig(lab, mock=mock)
        set_host(rig, DUCK_HOST, MOCK_PUBLIC_IP)
        before = config_hashes(rig.router)
        run = duckdns_install(rig)
        text = expect_exit(run, 0)
        check_in(text, f"DDNS works: {DUCK_HOST} points to {MOCK_PUBLIC_IP}.")
        ddns_settled(ctx, rig, mock)
        # Another package adds a config file after the install; an unrelated
        # setting changes in a file that existed before.
        rig.con.ok("touch /etc/config/wvtest && uci set wvtest.main=thing && uci set wvtest.main.x=1 && uci commit wvtest")
        wvtest = rig.con.ok("sha256sum /etc/config/wvtest").split()[0]
        rig.con.ok("uci set system.@system[0].hostname=changed && uci commit system")

        run = Installer(rig, "rollback")
        run.answer(r"Roll back\? \[y/N\]: ", "y")
        text = expect_exit(run, 0)
        check_in(text, "Other changes made to those files since are undone too")
        check_in(text, "Rolled back.")
        after = config_hashes(rig.router)
        problems = [p for p in diff_hashes(before, after) if p not in ("new ddns", "new wvtest")]
        check(not problems, "/etc/config differs from the pre-install snapshot: " + ", ".join(problems))
        check(after.get("wvtest") == wvtest, "another package's config file did not survive the rollback")
        check("wg_installer" not in after, "/etc/config/wg_installer survived the rollback")
        check(not uci_has(rig.router, "ddns.wgi_ddns"), "wgi_ddns survived the rollback")
        check(sections_of_type(rig.router, "ddns", "service") == ["myddns_ipv4", "myddns_ipv6"], "the stock ddns sections changed")
        check(page_absent(rig.router), "the LuCI page files are still there")
        check(not iface_known(rig.router, "wg0"), "netifd still has wg0 after the rollback")
        check(rig.con.ok("uci changes").strip() == "", "uncommitted UCI changes left")
        no_updater_left(rig.router, "rollback")


def uninstall_keep_case(ctx: Ctx) -> None:
    """Install, run again, uninstall keeping packages: only the installer's
    sections go; the stock myddns_* sections stay byte-identical throughout."""
    with ctx.lab("uninstall-keep") as lab:
        mock = lab.mock()
        rig = make_rig(lab, mock=mock)
        set_host(rig, DUCK_HOST, MOCK_PUBLIC_IP)
        configs = ("network", "firewall", "dhcp", "system", "uhttpd", "luci", "rpcd", "dropbear")
        pre = {c: uci_show(rig.router, c) for c in configs}
        run = duckdns_install(rig)
        expect_exit(run, 0)
        ddns_settled(ctx, rig, mock)

        def stock_ddns() -> str:
            return config_blocks(
                rig.router, "/etc/config/ddns",
                lambda h: h.startswith("config ddns") or "myddns_" in h,
            )

        stock = stock_ddns()
        check("myddns_ipv4" in stock and "myddns_ipv6" in stock, f"stock ddns sections not found:\n{stock}")
        again = rerun_defaults(rig, "duckdns")
        text = expect_exit(again, 0)
        check_in(text, f"DDNS settings for {DUCK_HOST} are unchanged.")
        check(stock_ddns() == stock, "the stock ddns sections changed on the second run")
        rig.con.ok("uci set system.@system[0].hostname=keepme && uci commit system")

        run = Installer(rig, "uninstall")
        run.answer(r"Uninstall\? \[y/N\]: ", "y")
        run.answer(r"Also remove the packages it installed \([^)]*\)\? \[y/N\]: ", "n")
        text = expect_exit(run, 0)
        check_in(text, "Uninstalled.")
        check_in(text, "Removed the DDNS setting this installer made.")
        now_stock = stock_ddns()
        check(now_stock == stock, f"the stock ddns sections changed on uninstall:\n--- before\n{stock}\n--- after\n{now_stock}")
        for config in configs:
            now = uci_show(rig.router, config)
            want = pre[config]
            if config == "system":
                want = [
                    "system.@system[0].hostname='keepme'" if line.startswith("system.@system[0].hostname=") else line
                    for line in want
                ]
            check(now == want, f"uninstall left {config} different from before the install:\n"
                  + "\n".join(sorted(set(now) ^ set(want))))
        check(rig.con.run("[ ! -e /etc/config/wg_installer ]").status == 0, "the state file is still there")
        check(not uci_has(rig.router, "ddns.wgi_ddns"), "wgi_ddns is still there")
        check(page_absent(rig.router), "the LuCI page files are still there")
        check(not iface_known(rig.router, "wg0"), "netifd still has wg0")
        check(pkg_installed(ctx, rig.router, "wireguard-tools"), "packages were removed although the answer was no")
        check(rig.con.run("ubus call luci getVersion >/dev/null 2>&1 || ubus list luci >/dev/null").status == 0, "rpcd stopped answering")
        no_updater_left(rig.router, "uninstall")

        # A page install that cannot write the view (a file size limit stands in
        # for a full overlay) leaves no part of the page behind.
        result = rig.con.run(f"( ulimit -f 8; sh {PAGE_SCRIPT} )", 60)
        check(result.status == 1, f"the page install did not stop with status 1: {result.output}")
        check_in(result.output, "Could not write /www/luci-static/resources/view/wg-clients.js", "page installer output")
        check(page_absent(rig.router), "a failed page install left some of its files")


def uninstall_remove_case(ctx: Ctx) -> None:
    """Uninstall removing the packages the installer added, DDNS ones included."""
    with ctx.lab("uninstall-remove") as lab:
        mock = lab.mock()
        rig = make_rig(lab, mock=mock)
        set_host(rig, DUCK_HOST, MOCK_PUBLIC_IP)
        run = duckdns_install(rig)
        expect_exit(run, 0)
        packages = uci_get(rig.router, "wg_installer.main.packages").split()
        check(
            packages == ["luci-proto-wireguard", "wireguard-tools", "qrencode", "luci-app-ddns"],
            f"recorded packages: {packages}",
        )
        run = Installer(rig, "uninstall")
        run.answer(r"Uninstall\? \[y/N\]: ", "y")
        run.answer(r"Also remove the packages it installed \([^)]*\)\? \[y/N\]: ", "y")
        text = expect_exit(run, 0)
        check_in(text, "Uninstalled.")
        check_not_in(text, "Could not remove package")
        left = [p for p in packages if pkg_installed(ctx, rig.router, p)]
        check(not left, f"still installed after uninstall: {left}")
        also = {p: pkg_installed(ctx, rig.router, p) for p in ("ddns-scripts", "ddns-scripts-services", "kmod-wireguard", "luci-lib-uqr", "resolveip", "libqrencode")}
        ctx.note("after package removal still installed: " + (", ".join(p for p, v in also.items() if v) or "none of the dependencies"))
        ctx.note("/etc/config/ddns after package removal: " + ("kept" if rig.con.run("[ -e /etc/config/ddns ]").status == 0 else "gone"))
        check(page_absent(rig.router), "the LuCI page files are still there")
        check(not iface_known(rig.router, "wg0"), "netifd still has wg0")
        no_updater_left(rig.router, "uninstall with package removal")


def rollback_uninstall(ctx: Ctx) -> None:
    """Rollback restores the snapshot; uninstall removes only the installer's work."""
    in_parallel(ctx, {
        "rollback": lambda: rollback_case(ctx),
        "uninstall-keep": lambda: uninstall_keep_case(ctx),
        "uninstall-remove": lambda: uninstall_remove_case(ctx),
    })


def bad_input(ctx: Ctx) -> None:
    """Bad answers are refused and asked again; end of input and a pipe stop
    with a clear message; nothing changes."""
    with ctx.lab("main") as lab:
        rig = make_rig(lab)
        con = rig.con
        before = config_hashes(rig.router)

        run = Installer(rig, command=f"cat {INSTALLER} | sh")
        text = expect_exit(run, 1)
        check_in(text, "This script asks questions, so it cannot be piped into sh. Run:")
        check_in(text, "wget -O /tmp/wg.sh https://raw.githubusercontent.com/harshyadav-bd/wireview-openwrt/main/wg-install.sh && sh /tmp/wg.sh")

        run = Installer(rig, "frobnicate")
        text = expect_exit(run, 2)
        check_in(text, "Usage: sh /tmp/wg.sh [rollback|uninstall]")
        for action in ("rollback", "uninstall"):
            run = Installer(rig, action)
            text = expect_exit(run, 1)
            check_in(text, "This installer has not set up WireGuard on this router, so there is nothing to undo.")

        run = Installer(rig)
        port_msg = "Enter a port from 1 to 65535 that nothing else on the router uses."
        for bad in ("99999", "0", "abc", "53", "51820;reboot"):
            run.refused(PORT, bad, port_msg)
        run.answer(PORT, "")
        subnet_msg = "Enter a private network from /16 to /30, such as 10.9.0.0/24, that no address or route here uses."
        for bad in ("8.8.8.0/24", "192.168.1.0/24", "10.9.0.0/8", "10.9.0.0", "$(reboot)"):
            run.refused(SUBNET, bad, subnet_msg)
        run.answer(SUBNET, "")
        for bad in ("both", "FULL"):
            run.refused(MODE, bad, "Type full or home.")
        run.answer(MODE, "")
        run.refused(LAN_CLASH, "maybe", "Please answer y or n.")
        run.answer(LAN_CLASH, "")
        name_msg = "Use 1 to 40 letters, digits, spaces, - or _."
        for bad in ("a'b", "$(reboot)", "x" * 41, "a.b"):
            run.refused(CLIENT, bad, name_msg)
        run.answer(CLIENT, "")
        for bad in ("5", "duck"):
            run.refused(DDNS, bad, "Type 1, 2, 3 or 4.")
        run.answer(DDNS, "")
        run.refused(LOOKUP, "maybe", "Please answer y or n.")
        run.answer(LOOKUP, "n")
        address_msg = "Enter a public IPv4 address or hostname, optionally with :port, without https://."
        for bad in ("https://example.com", "a b", "1.2.3.4:99999", "x;reboot"):
            run.refused(ADDRESS, bad, address_msg)
        run.answer(ADDRESS, "10.0.2.2")
        run.refused(APPLY, "sure", "Please answer y or n.")
        run.answer(APPLY, "n")
        text = expect_exit(run, 0, PROMPT_TIMEOUT)
        check_in(text, "Nothing was changed.")

        for where in (SUBNET, APPLY):
            run = Installer(rig)
            run.answer(PORT, "")
            if where == APPLY:
                run.answer(SUBNET, "")
                run.answer(MODE, "")
                run.answer(LAN_CLASH, "")
                run.answer(CLIENT, "")
                run.answer(DDNS, "")
                private_wan_endpoint(run)
            run.expect(where)
            con.send_eof()
            text = expect_exit(run, 1, PROMPT_TIMEOUT)
            check_in(text, "Error: No answer (end of input).")
            check_in(text, "Nothing was changed.")

        after = config_hashes(rig.router)
        check(before == after, "/etc/config changed: " + ", ".join(diff_hashes(before, after)))
        check(con.run("[ ! -e /etc/wg-installer ]").status == 0, "a backup folder was created")
        check(con.ok("uci changes").strip() == "", "uncommitted UCI changes left")
        check(not pkg_installed(ctx, rig.router, "wireguard-tools"), "a package was installed")
        check(page_absent(rig.router), "the LuCI page was installed")


def forced_failure(ctx: Ctx) -> None:
    """Another program takes the WireGuard port after the installer checked
    it; wg0 cannot come up, and the installer restores the backup."""
    with ctx.lab("main") as lab:
        mock = lab.mock()
        rig = make_rig(lab, mock=mock)
        con = rig.con
        set_host(rig, DUCK_HOST, MOCK_PUBLIC_IP)
        before = config_hashes(rig.router)
        # Test-side sabotage: once the backup exists (the installer is past its
        # questions and changing things), a stray dnsmasq binds UDP 51820.
        con.ok(
            "( while ! ls /etc/wg-installer/backups/*.tar.gz >/dev/null 2>&1; do sleep 1; done; "
            "exec dnsmasq --keep-in-foreground --conf-file=/dev/null --port=51820 "
            "--pid-file=/tmp/wv-sabotage.pid ) >/dev/null 2>&1 </dev/null &"
        )
        run = duckdns_install(rig)
        text = expect_exit(run, 1)
        for line in (
            f"DDNS works: {DUCK_HOST} points to {MOCK_PUBLIC_IP}.",
            "Error: wg0 did not come up listening on UDP port 51820.",
            "Your previous settings were restored from /etc/wg-installer/backups/config-",
        ):
            check_in(text, line)
        check_not_in(text, "Scan this with the WireGuard app")
        check(con.run("netstat -lnu | grep -q ':51820 '").status == 0, "the sabotage did not hold the port")
        after = config_hashes(rig.router)
        problems = [p for p in diff_hashes(before, after) if p != "new ddns"]
        check(not problems, "/etc/config was not restored: " + ", ".join(problems))
        check(not uci_has(rig.router, "ddns.wgi_ddns"), "wgi_ddns survived the restore")
        check(not iface_known(rig.router, "wg0"), "netifd still has wg0")
        check(con.ok("uci changes").strip() == "", "uncommitted UCI changes left")
        check(page_absent(rig.router), "the LuCI page was installed")
        no_updater_left(rig.router, "the failure-path restore")
        check(con.run("ls -A /etc/config | grep -q wgi").status != 0, "a temporary restore file was left in /etc/config")

        # With the port free again, the installer completes.
        con.ok("kill $(cat /tmp/wv-sabotage.pid)")
        run = duckdns_install(rig)
        text = expect_exit(run, 0)
        check_in(text, "wg0 is up and listening on UDP port 51820.")


KEEP_FILE: Final = "/lib/upgrade/keep.d/wg-installer"


def flash_stock_image(ctx: Ctx, rig: Rig, target: str) -> None:
    """Download ``target``'s stock image inside the router, check it against
    the pinned SHA-256 and sysupgrade to it, keeping settings; wait for the
    reboot."""
    con = rig.con
    name = f"openwrt-{target}-x86-64-generic-ext4-combined.img.gz"
    url = f"https://downloads.openwrt.org/releases/{target}/targets/x86/64/{name}"
    con.ok(f"wget -q -O /tmp/fw.img.gz {url}", 900)
    got = con.ok("sha256sum /tmp/fw.img.gz").split()[0]
    check(got == qemu.IMAGE_SHA256[target], f"downloaded image has sha256 {got}, pinned {qemu.IMAGE_SHA256[target]}")
    test = con.run("sysupgrade -T /tmp/fw.img.gz", 300)
    check(test.status == 0, f"sysupgrade -T refused the image: {test.output}")
    rig.router.reboot_with("sysupgrade /tmp/fw.img.gz", 900)
    release = con.ok(". /etc/openwrt_release; echo $DISTRIB_RELEASE").strip()
    check(release == target, f"after the upgrade the router runs {release}, expected {target}")
    # dnsmasq restarts in the first seconds after a boot, and the router
    # resolves no names meanwhile. A person takes longer than that to log in
    # again, so the run that follows waits for a minute of uptime too.
    con.wait_for("[ \"$(cut -d. -f1 /proc/uptime)\" -ge 60 ]", 120, 5.0)


def upgrade_case(ctx: Ctx, target: str) -> None:
    with ctx.lab("main") as lab:
        rig = make_rig(lab, client=True)
        con = rig.con
        client = rig.client
        assert client is not None
        run = plain_install(rig)
        first_qr = check_qr(run, rig, "wg0", "phone")
        connect(rig, first_qr)
        ping(client, "10.9.0.1")
        sid = peer_of(rig.router, "wg0", "phone")
        keys = (uci_get(rig.router, "network.wg0.private_key"), uci_get(rig.router, f"network.{sid}.private_key"))
        snapshot = uci_get(rig.router, "wg_installer.main.backup")
        check(uci_get(rig.router, "wg_installer.main.release") == ctx.version, "the state does not record the release")
        check(con.ok(f"cat {KEEP_FILE}") == f"/etc/wg-installer\n{KEEP_FILE}\n", "unexpected keep file contents")
        kept = con.ok("sysupgrade -l").split()
        for path in (*PAGE_FILES, "/etc/config/wg_installer", KEEP_FILE, snapshot):
            check(path in kept, f"sysupgrade -l does not list {path}")
        ctx.note("sysupgrade -l: " + " ".join(p for p in kept if "wg" in p))
        # What Attended Sysupgrade clients send to the image builder.
        listed = con.run("ubus call rpc-sys packagelist")
        recorded = uci_get(rig.router, "wg_installer.main.packages").split()
        if listed.status != 0 and not ctx.apk:
            ctx.note(f"rpc-sys packagelist: {listed.output.strip()} (no rpc-sys object on this image)")
        else:
            missing = [p for p in recorded if f'"{p}"' not in listed.output]
            check(listed.status == 0 and bool(recorded) and not missing, f"rpc-sys packagelist does not list {missing or recorded}: {listed.output.strip()[:200]}")
        backups = con.ok("ls /etc/wg-installer/backups").split()

        flash_stock_image(ctx, rig, target)
        check(not pkg_installed(Ctx(ctx.scenario, target, ctx.log_dir), rig.router, "wireguard-tools"),
              "wireguard-tools survived a stock-image upgrade")
        check(con.run("command -v wg").status != 0, "wg is still present after the upgrade")
        sid = peer_of(rig.router, "wg0", "phone")
        check((uci_get(rig.router, "network.wg0.private_key"), uci_get(rig.router, f"network.{sid}.private_key")) == keys,
              "keys changed in the upgrade")
        check(page_installed(rig.router), "the LuCI page files did not survive the upgrade")
        check(con.ok("ls /etc/wg-installer/backups").split() == backups, "the backups did not survive the upgrade")
        check(con.run(f"[ -f {snapshot} ] && [ -f {KEEP_FILE} ]").status == 0, "the snapshot or the keep file is gone")

        copy_scripts(rig.router)
        run = rerun_defaults(rig)
        text = expect_exit(run, 0)
        check_in(text, "Install packages: luci-proto-wireguard wireguard-tools qrencode")
        check_in(text, "wg0 is up and listening on UDP port 51820.")
        check(pkg_installed(Ctx(ctx.scenario, target, ctx.log_dir), rig.router, "wireguard-tools"), "packages were not reinstalled")
        sid = peer_of(rig.router, "wg0", "phone")
        check((uci_get(rig.router, "network.wg0.private_key"), uci_get(rig.router, f"network.{sid}.private_key")) == keys,
              "keys changed on the run after the upgrade")
        check(check_qr(run, rig, "wg0", "phone") == first_qr, "the QR config changed after the upgrade")
        # The client still has the tunnel it was given before the upgrade.
        ping(client, "10.9.0.1", 120)

        run = Installer(rig, "rollback")
        run.answer(r"Roll back\? \[y/N\]: ", "n")
        text = expect_exit(run, 0, PROMPT_TIMEOUT)
        warning = f"The snapshot was taken on OpenWrt {ctx.version}, and this router now runs {target}."
        if target == ctx.version:
            check_not_in(text, "The snapshot was taken on OpenWrt")
        else:
            check_in(text, warning)
            check_in(text, "uninstall instead")
        check_in(text, "Nothing was changed.")


def firmware_upgrade(ctx: Ctx) -> None:
    """Install, sysupgrade to the same release's stock image keeping settings,
    then run again: packages come back, keys and the client's tunnel stay."""
    upgrade_case(ctx, ctx.version)


def cross_upgrade(ctx: Ctx) -> None:
    """Install on 24.10.8, sysupgrade to the 25.12.7 stock image keeping
    settings, then run again under apk; rollback warns about the release."""
    if not ctx.version.startswith("24."):
        raise Skipped("the cross-release upgrade starts from 24.10.8")
    upgrade_case(ctx, "25.12.7")


def unit_in_vm(ctx: Ctx) -> None:
    """tests/unit.sh under BusyBox ash in the router, files in repo layout."""
    with ctx.lab("main") as lab:
        router = lab.router(boot=True)
        con = router.console
        con.ok("mkdir -p /tmp/u/tests")
        con.put_file((ROOT / "wg-install.sh").read_bytes(), "/tmp/u/wg-install.sh")
        con.put_file((ROOT / "wg-clients-install.sh").read_bytes(), "/tmp/u/wg-clients-install.sh")
        con.put_file((TESTS_DIR / "unit.sh").read_bytes(), "/tmp/u/tests/unit.sh")
        check("BusyBox" in con.ok("sh --help 2>&1 | head -1"), "sh is not BusyBox ash")
        result = con.run("sh /tmp/u/tests/unit.sh", 600)
        lines = [line for line in result.output.splitlines() if line.strip()]
        last = lines[-1] if lines else ""
        ctx.note(f"unit.sh last line: {last}")
        failures = [line for line in lines if line.startswith("FAIL")]
        check(result.status == 0 and re.fullmatch(r"\d+ tests, 0 failed", last) is not None,
              f"unit.sh exited {result.status}: {last}\n" + "\n".join(failures[:20]))


# ---------------------------------------------------------------- running


def in_parallel(ctx: Ctx, cases: Mapping[str, Callable[[], None]]) -> None:
    """Run independent sub-cases in threads; fail naming each that failed."""
    errors: dict[str, BaseException] = {}

    def body(name: str, fn: Callable[[], None]) -> None:
        try:
            fn()
        except BaseException as err:  # reported below
            errors[name] = err

    threads = [threading.Thread(target=body, args=(n, f), daemon=True) for n, f in cases.items()]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    if errors:
        skipped = {n: e for n, e in errors.items() if isinstance(e, Skipped)}
        failed = {n: e for n, e in errors.items() if not isinstance(e, Skipped)}
        if failed:
            raise Failed("; ".join(f"[{n}] {describe(e)}" for n, e in failed.items()))
        raise Skipped("; ".join(f"[{n}] {e}" for n, e in skipped.items()))


def describe(err: BaseException) -> str:
    if isinstance(err, (Failed, Skipped)):
        return str(err)
    return f"{type(err).__name__}: {err}"


SCENARIOS: Final[dict[str, tuple[str, Callable[[Ctx], None]]]] = {
    "full-tunnel": ("fresh install, full tunnel", full_tunnel),
    "second-run": ("second run", second_run),
    "home-only": ("home only, page from GitHub", home_only),
    "foreign-wg": ("foreign wg0", foreign_wg0),
    "subnet-clash": ("subnet clash", subnet_clash),
    "lan-clash": ("home LAN on a common range", lan_clash),
    "wan": ("WAN private / CGNAT / public", wan_kinds),
    "ddns": ("DDNS: DuckDNS and Cloudflare", ddns_providers),
    "rollback": ("rollback and uninstall", rollback_uninstall),
    "bad-input": ("bad input, end of input, pipe", bad_input),
    "failure": ("forced failure restores backup", forced_failure),
    "upgrade": ("firmware upgrade, same release", firmware_upgrade),
    "upgrade-cross": ("firmware upgrade 24.10 to 25.12", cross_upgrade),
    "unit": ("tests/unit.sh under BusyBox ash", unit_in_vm),
}


def run_one(scenario: str, version: str, log_root: Path) -> Outcome:
    ctx = Ctx(scenario, version, log_root)
    began = time.monotonic()
    status: Status = "PASS"
    reason = ""
    try:
        SCENARIOS[scenario][1](ctx)
    except Skipped as err:
        status, reason = "SKIP", str(err)
    except Failed as err:
        status, reason = "FAIL", str(err)
    except qemu.HarnessError as err:
        status, reason = "FAIL", f"harness: {err}"
    except Exception as err:  # a bug in a scenario is a failure, with its trace
        status = "FAIL"
        reason = f"{type(err).__name__}: {err}\n{traceback.format_exc()}"
    logs = ctx.log_dir if ctx.kept_logs else None
    return Outcome(scenario, version, status, reason, time.monotonic() - began, ctx.notes, logs)


def report(outcome: Outcome) -> None:
    title = SCENARIOS[outcome.scenario][0]
    head = f"{outcome.status}  {outcome.scenario:<13} {title:<31} {outcome.version}  ({outcome.seconds:.0f} s)"
    lines = [head]
    if outcome.reason:
        first, _, rest = outcome.reason.partition("\n")
        lines.append(f"      reason: {first}")
        lines += [f"        {line}" for line in rest.splitlines()[:40]]
    for note in outcome.notes:
        lines.append(f"      note: {note}")
    if outcome.logs is not None:
        lines.append(f"      logs: {outcome.logs}")
    say("\n".join(lines))


def summary(outcomes: Sequence[Outcome], versions: Sequence[str], seconds: float) -> str:
    rows = [["scenario", *versions]]
    for scenario, (title, _) in SCENARIOS.items():
        cells = []
        for version in versions:
            found = [o for o in outcomes if o.scenario == scenario and o.version == version]
            cells.append(found[0].status if found else "")
        if any(cells):
            rows.append([f"{scenario:<13} {title}", *cells])
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    text = ["\n".join("  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)) for row in rows)]
    counts = {s: sum(o.status == s for o in outcomes) for s in ("PASS", "FAIL", "SKIP")}
    text.append(
        f"{counts['PASS']} passed, {counts['FAIL']} failed, {counts['SKIP']} skipped "
        f"in {seconds / 60:.1f} min"
    )
    return "\n".join(text)


def prune_logs(keep: int = 3) -> None:
    if not qemu.LOG_DIR.exists():
        return
    runs = sorted(qemu.LOG_DIR.glob("e2e-*"), key=lambda p: p.stat().st_mtime)
    for old in runs[:-keep]:
        shutil.rmtree(old, ignore_errors=True)


def main(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("-r", "--release", nargs="*", default=[], help="releases (prefix match: 24.10, 25.12)")
    parser.add_argument("-s", "--scenario", nargs="*", default=[], help="scenario ids (see --list)")
    parser.add_argument("-j", "--jobs", type=int, default=6, help="scenarios run at once (default 6)")
    parser.add_argument("--list", action="store_true", help="list the scenarios and exit")
    args = parser.parse_args(argv)
    if args.list:
        for key, (title, fn) in SCENARIOS.items():
            print(f"{key:<13}  {title}")
        return 0
    versions = [v for v in qemu.RELEASES if not args.release or any(v.startswith(r) for r in args.release)]
    unknown = [s for s in args.scenario if s not in SCENARIOS]
    if not versions or unknown:
        parser.error(f"unknown release or scenario: {args.release} {unknown}")
    scenarios = args.scenario or list(SCENARIOS)
    for version in versions:
        qemu.fetch_image(version)

    log_root = qemu.LOG_DIR / time.strftime("e2e-%Y%m%d-%H%M%S")
    jobs = [(s, v) for s in scenarios for v in versions]
    say(f"Running {len(jobs)} scenario runs, {args.jobs} at a time; logs of failures go to {log_root}")
    outcomes: list[Outcome] = []
    pending = list(jobs)
    lock = threading.Lock()
    began = time.monotonic()

    def worker() -> None:
        while True:
            with lock:
                if not pending:
                    return
                scenario, version = pending.pop(0)
            outcome = run_one(scenario, version, log_root)
            with lock:
                outcomes.append(outcome)
            report(outcome)

    # Daemon threads: on Ctrl-C or SIGTERM the main thread exits and
    # qemu.py's atexit hook kills every VM.
    threads = [threading.Thread(target=worker, daemon=True) for _ in range(max(1, args.jobs))]
    for thread in threads:
        thread.start()
    for thread in threads:
        while thread.is_alive():
            thread.join(1.0)
    prune_logs()
    order = {key: i for i, key in enumerate(SCENARIOS)}
    outcomes.sort(key=lambda o: (order[o.scenario], o.version))
    say("\n" + summary(outcomes, versions, time.monotonic() - began))
    return 1 if any(o.status == "FAIL" for o in outcomes) or len(outcomes) < len(jobs) else 0


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda signum, frame: sys.exit(128 + signum))
    signal.signal(signal.SIGHUP, lambda signum, frame: sys.exit(128 + signum))
    sys.exit(main(sys.argv[1:]))
