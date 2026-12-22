# wireview-openwrt

One command that turns an OpenWrt 24.10 or 25.12 router into a WireGuard VPN
server. It installs the packages it needs, creates the VPN interface, firewall
zone and rule, and adds a LuCI page (VPN > WireGuard Clients) for adding and
removing clients. It can also set up a DDNS name. At the end it prints the
first client's QR code in the terminal, ready to scan with the WireGuard app.

Already running WireGuard on the router? You can
[install only the page](#already-have-wireguard-install-only-the-luci-page).

<img src="docs/screenshots/luci-clients-page.png" alt="The WireGuard Clients page in LuCI: two clients with green online dots, their VPN addresses, last handshake, data use, and buttons for QR / Config, Disable and Delete">

## Install

Log in to the router over SSH as root (for example `ssh root@192.168.1.1`) and
run:

    wget -O /tmp/wg.sh https://raw.githubusercontent.com/harshyadav-bd/wireview-openwrt/main/wg-install.sh && sh /tmp/wg.sh

The script is saved to a file first, not piped into `sh`, because it asks you
questions and needs to read your answers from the keyboard; if you pipe it
into `sh`, it stops without changing anything and prints this command.

Nothing on the router changes until you have answered every question, read the
summary and typed `y` (or pressed Enter) at `Apply? [Y/n]`.

`/tmp` is emptied when the router reboots. To run the script again later, run
the same command again.

### Already have WireGuard? Install only the LuCI page

If the router already runs a WireGuard server and you only want the page for
managing its clients, run this instead:

    wget -O /tmp/wg-clients.sh https://raw.githubusercontent.com/harshyadav-bd/wireview-openwrt/main/wg-clients-install.sh && sh /tmp/wg-clients.sh

It asks nothing and changes no settings: no interface, firewall rule, key or
client is touched. It adds the page's four files (listed under
[What it changes on the router](#what-it-changes-on-the-router)) and reloads
LuCI. If `luci-proto-wireguard` is missing it installs that package first and
asks you to reboot once. Then log out of LuCI, log back in, and open
VPN > WireGuard Clients; see
[Managing clients in LuCI](#managing-clients-in-luci).

The page shows every WireGuard interface on the router with its existing
clients. Two things differ for clients you created before installing it:

- **QR / Config** is available only for clients whose private key is stored
  on the router. For the others the button is disabled; they keep working, and
  clients you add through the page get a QR code.
- Open **Client settings** once to check the public address clients connect
  to. The page proposes your DDNS name or public WAN address.

`sh /tmp/wg-clients.sh remove` takes the page off again and leaves your
clients alone.

Do not use the full installer above for this: on a router that already has
WireGuard it leaves your interface untouched and sets up a second one beside
it.

## Requirements

- OpenWrt 24.10 or 25.12. On other releases the script warns you and asks
  `Continue anyway? [y/N]`; they are untested.
- A root shell on the router (SSH).
- Internet access from the router: it downloads packages, and the LuCI page if
  `wg-clients-install.sh` is not in the same folder as the script.
- About 2 MB (2048 KB) free in `/overlay` when packages need installing. The
  script checks this before changing anything.
- LuCI, for the client page. Without it the VPN still works, but the page
  cannot be installed.
- No unsaved settings changes. If LuCI shows pending changes (top right), or
  `uci changes` prints anything, apply or revert them first.

## What it asks

Each answer is checked, and you are asked again if it is not valid. Press
Enter to accept the default shown in brackets.

| Prompt | Default | What it accepts |
|---|---|---|
| `WireGuard UDP port` | `51820`, or the next port above it that nothing on the router uses | 1 to 65535, not used by another WireGuard interface or any program listening on UDP |
| `VPN subnet` | `10.9.0.0/24`. If that is in use it says so and offers the next free /24 | A private IPv4 network (inside 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16) from /16 to /30 that overlaps no address or route on the router and no other WireGuard interface. The router takes the first address (for example 10.9.0.1). |
| `Send all traffic through the VPN (full) or only home network traffic (home)` | `full` | `full` or `home` (see below) |
| `Add your home network to every client profile?` | `Y` on a first install. On a later run, `Y` if client configs already list it and `N` if they do not | `y` or `n`. Asked only when your home LAN uses or includes 192.168.0.x, 192.168.1.x or 10.0.0.x, and not when you have changed **Extra addresses** under Client settings in LuCI. See [Networks on the same range as your home](#networks-on-the-same-range-as-your-home). |
| `First client name` | `phone` | 1 to 40 letters, digits, spaces, `-` or `_`, not starting or ending with a space |
| `DDNS: choose 1, 2, 3 or 4` | `4` (skip) | `1` DuckDNS, `2` Cloudflare, `3` I already have a hostname, `4` Skip |
| `Apply?` | `Y` | `y` or `n` |

**Full tunnel or home only.** With `full`, everything a client sends goes
through the VPN to your home and out to the internet from there, as if the
device were at home. With `home`, only traffic for your home network (the LAN)
and the VPN subnet goes through the VPN; other internet traffic leaves
directly from wherever the device is. In both cases the client uses the router
as its DNS server.

**DDNS** (dynamic DNS) gives your home a fixed name, such as
`myhome.duckdns.org`, that is updated whenever your internet provider changes
your public IP address. Clients connect to the name, so they keep working after
the address changes, and you do not need a static IP address from your
provider. Depending on the choice, more questions follow:

| Choice | Questions |
|---|---|
| 1 DuckDNS | `DuckDNS subdomain (the part before .duckdns.org)` (lowercase letters, digits and `-`), then `DuckDNS token` (hex digits and `-`). See [DuckDNS](#duckdns). |
| 2 Cloudflare | `Cloudflare hostname, such as vpn.example.com`, then `Cloudflare zone` (default: the last two parts of the hostname, such as `example.com`), then `Cloudflare API token` (letters, digits, `-` and `_`). See [Cloudflare prerequisites](#cloudflare-prerequisites). |
| 3 I already have a hostname | `Your hostname, such as vpn.example.com`. Nothing is installed or updated for it; clients are simply given this name. |
| 4 Skip | See below. |

DDNS hostnames must be lowercase. Hostnames and tokens are limited to the
characters listed, which keeps quotes and shell syntax out of the DDNS
settings (the Cloudflare update script passes them through the shell);
anything else is refused before it is saved. A token is visible on screen
while you type or paste it, because stock OpenWrt cannot hide typed input. The
installer does not print it again and keeps it out of its log.

**The address clients connect to.** With a DDNS name or your own hostname,
clients connect to that name. If you skip DDNS:

- If the router's WAN address is public, clients connect to it (or to the name
  of a DDNS service you already had enabled on the router). Nothing is asked,
  unless an earlier run stored an address, which is then offered again under
  `Address clients connect to`.
- If the WAN address is private or in the CGNAT range, or the WAN has no IPv4
  address, the script asks
  `Look up your public IP address at https://checkip.amazonaws.com/? [Y/n]`.
  It then asks `Address clients connect to`, offering the address it found.
  You can type a public IPv4 address or a hostname, optionally followed by
  `:port`, instead.

**Summary.** Before `Apply?`, the script lists every change it is about to
make: the backup, the packages to install, the interface, port and address,
the client, the address clients connect to, the DDNS setting, the firewall
zone and rule, the LuCI page and the state file. It also lists any WireGuard
interfaces it found and will leave untouched. When client configs will list
your home network, or stop listing it, the summary says that too.

## What it changes on the router

It looks for existing WireGuard interfaces first. Any it did not create
itself are listed and never modified: it picks a name, port and subnet that
none of them use.

**Packages.** Only those not already installed:
`luci-proto-wireguard`, `wireguard-tools` and `qrencode`, plus `luci-app-ddns`
for DuckDNS, or `luci-app-ddns` and `ddns-scripts-cloudflare` for Cloudflare.
The package manager (`apk` on 25.12, `opkg` on 24.10) also installs their
dependencies. The names the script installed are recorded so that uninstall
can offer to remove them.

**`/etc/config/network`**

| Section | Option | Value |
|---|---|---|
| `wg0` (type `interface`; `wg1`, `wg2`... if the name is taken) | `proto` | `wireguard` |
| | `private_key` | The server's private key, generated on the router |
| | `listen_port` | The port you chose |
| | `addresses` | The router's VPN address, such as `10.9.0.1/24` |
| | `client_home_only` | `0` for full tunnel, `1` for home only |
| | `client_dns` | The router's VPN address, such as `10.9.0.1`, or its LAN address when nothing answers DNS on the VPN address. Any other DNS server you set yourself is kept. |
| | `client_endpoint` | The DDNS name, your hostname, or the address you typed. Not set (and removed if present) when clients use the router's public WAN address, or a DDNS name that was already set up on the router, so the LuCI page keeps following it. |
| | `client_extra_ips` | Your home LAN written as its two halves, such as `192.168.1.0/25, 192.168.1.128/25`, when you answer yes to the question about your home network. Not set (and removed if present) when you answer no. A value you set yourself under Client settings in LuCI is kept. See [Networks on the same range as your home](#networks-on-the-same-range-as-your-home). |
| An unnamed section of type `wireguard_wg0` (the first client) | `description` | The client name |
| | `public_key`, `private_key` | The client's keys, generated on the router |
| | `allowed_ips` | The client's address, such as `10.9.0.2/32` |

The `client_*` options are read by the LuCI page, not by WireGuard. The
client's private key is stored on the router so that the page can show its QR
code again later.

**`/etc/config/firewall`**

| Section | Type | Options |
|---|---|---|
| `wgi_zone` | `zone` | `name` `vpn` (or `wgvpn` if a zone named `vpn` already exists), `input` `ACCEPT`, `output` `ACCEPT`, `forward` `REJECT`, `network` `wg0` |
| `wgi_fwd_lan` | `forwarding` | `src` the VPN zone, `dest` the zone holding your LAN |
| `wgi_fwd_wan` | `forwarding` | `src` the VPN zone, `dest` the zone holding your WAN |
| `wgi_rule` | `rule` | `name` `Allow-WireGuard`, `src` the WAN zone, `proto` `udp`, `dest_port` your port, `target` `ACCEPT` |

The LAN and WAN zones are found by the networks they contain, not by name.
`input ACCEPT` means VPN clients can reach the router itself, including LuCI
and SSH. Both forwardings are added whichever traffic mode you chose, so the
per-client "All traffic / Home network only" setting in LuCI keeps working.

**`/etc/config/ddns`** (DuckDNS or Cloudflare only; the file is created if
missing). One section, `wgi_ddns` (type `service`). The stock example sections
are left alone.

| Option | DuckDNS | Cloudflare |
|---|---|---|
| `enabled` | `1` | `1` |
| `service_name` | `duckdns.org` | `cloudflare.com-v4` |
| `username` | not set | `Bearer` |
| `password` | your token | your API token |
| `domain` | the subdomain, such as `myhome` | `host@zone`, such as `vpn@example.com` (`@example.com` for the zone itself) |
| `lookup_host` | `myhome.duckdns.org` | `vpn.example.com` |
| `use_https` | `1` | `1` |
| `interface` | the WAN interface, normally `wan` | the WAN interface, normally `wan` |
| `ip_source`, `ip_network` | `network` and the WAN interface when the WAN address is public | same |
| `ip_source`, `ip_url` | `web` and `https://checkip.amazonaws.com/` when it is not | same |

The DDNS service is enabled at boot (`/etc/init.d/ddns enable`) and started.

**`/etc/config/wg_installer`** (new). The script's own record, section `main`
(type `installer`): `iface` (the interface name), `backup` (the snapshot from
before the first install), `release` (the OpenWrt release that snapshot was
taken on), a list `packages` (what it installed) and `ddns` (`duckdns`,
`cloudflare` or `hostname`). A second run, rollback and uninstall read it.

**Files**

| Path | What |
|---|---|
| `/etc/wg-installer/backups/config-YYYYmmdd-HHMMSS.tar.gz` | A copy of all of `/etc/config`, taken each time you apply setup, roll back or uninstall, before anything changes. The newest 5 are kept, plus the snapshot from before the first install. The folders are mode 700 and the files mode 600. They are kept through firmware upgrades. **The backups contain the VPN's private keys and any DDNS token.** |
| `/lib/upgrade/keep.d/wg-installer` | Tells firmware upgrades that keep settings to also keep `/etc/wg-installer` and this file |
| `/www/luci-static/resources/view/wg-clients.js` | The LuCI page |
| `/usr/share/luci/menu.d/luci-app-wg-clients.json` | Its menu entry |
| `/usr/share/rpcd/acl.d/luci-app-wg-clients.json` | Its permissions |
| `/lib/upgrade/keep.d/luci-app-wg-clients` | Keeps the three files above across firmware upgrades that keep settings |
| `/tmp/wg-install.log` | The log, mode 600. It is in RAM and lost on reboot. |

**Services.** The network is reloaded, or restarted if WireGuard support was
only just installed (a remote session may pause for a moment). The firewall is
reloaded, LuCI's caches in `/tmp` are cleared and `rpcd` is reloaded. The
script then waits up to 60 seconds for the interface to come up listening on
your port.

If anything fails after the backup is taken, the script puts the settings
files back from that backup, reloads the network and firewall, and says so.
Packages it already installed stay installed.

## Running it again, rollback and uninstall

When the script finds its own earlier install, it asks:

    WireGuard was set up here by this installer (interface wg0).
      1) Run setup again (keeps keys and clients)
      2) Roll back to the settings from before the first install
      3) Uninstall
      4) Quit

You can also go straight to rollback or uninstall:

    sh /tmp/wg.sh rollback
    sh /tmp/wg.sh uninstall

**Run setup again** asks the same questions, with your current answers as
defaults. The VPN subnet is kept and not asked, because existing clients use
it. The server keys and every client are kept; pressing Enter at the client
name keeps your existing first client, and typing a new name adds another
client. Settings that are already right are not rewritten. A DDNS token is
never shown; Enter keeps the stored one. If you change the port or the address
clients connect to, the summary warns that existing clients stop working until
they scan a new QR code. The LuCI page is installed again and the QR code is
shown again.

The question about your home network (see
[Networks on the same range as your home](#networks-on-the-same-range-as-your-home))
is offered again when it applies, with the current state as its default: `Y`
if client configs already list your home network, `N` if they do not. If
your answer changes that and clients exist, the summary adds
`Note: devices already set up keep working, and need a new QR code to get this change`.

Earlier versions of this installer gave clients the router's LAN address as
their DNS server. A later run changes that to the router's VPN address, as
long as the router answers DNS there, and tells you so, for example:

    Client profiles now use 10.9.0.1 for DNS instead of 192.168.1.1; devices already set up keep working.

Any other DNS server you set yourself is left alone.

Rollback and uninstall differ in what they leave behind:

| | Rollback | Uninstall |
|---|---|---|
| Settings files | Every file in `/etc/config` that existed before the first install is put back exactly as it was then. **Other changes you made to those files since (Wi-Fi, LAN, port forwards...) are undone too.** | Only the installer's own sections are removed; everything else you changed since stays. |
| Installer's additions | Gone, because the files are put back: the interface, its clients and the firewall sections. `wg_installer` is deleted, and `wgi_ddns` is removed from `/etc/config/ddns` if that file did not exist before. | The interface and all of its clients (including ones added in LuCI), the four firewall sections, `wgi_ddns` and `wg_installer` are deleted. |
| Settings files of packages installed since (such as `/etc/config/ddns`) | Kept | Kept |
| Packages | Kept. Remove them by hand if you want to (the names are under [What it changes on the router](#what-it-changes-on-the-router)). | You are asked whether to remove the ones the installer added (`apk del`, or `opkg remove --autoremove`). Not offered while other WireGuard interfaces exist, or while another enabled DDNS setting needs the DDNS packages. |
| LuCI page | Removed | Removed |
| Backups | Kept, plus a new one from just before the rollback | Kept, plus a new one from just before the uninstall |
| Afterwards | Reboot the router so every restored setting takes effect | Nothing more to do |

The DDNS packages start their service at boot for as long as they are
installed; with `wgi_ddns` gone it has nothing of the installer's left to
update. The log in `/tmp` stays until the next reboot.

Rollback needs the snapshot from before the first install. If it is missing,
the script says so and suggests uninstall instead. If the snapshot was taken
on a different OpenWrt release than the router runs now (see
[Firmware upgrades](#firmware-upgrades)), rollback warns you and recommends
uninstall. Both ask for confirmation (default: no) before changing anything.

The backups hold private keys. When you no longer need them, delete them
together with the entry that keeps them through firmware upgrades:

    rm -rf /etc/wg-installer /lib/upgrade/keep.d/wg-installer

## Firmware upgrades

A firmware upgrade that keeps settings ("Keep settings" in LuCI, or
`sysupgrade` without `-n`) keeps everything the installer set up except,
depending on how you upgrade, the packages:

| | After the upgrade |
|---|---|
| The VPN settings: interface, server and client keys, clients, firewall zone and rule, DDNS setting | Kept |
| The LuCI page | Kept |
| The backups, including the snapshot from before the first install | Kept |
| The packages (WireGuard, `qrencode`, DDNS) | **Gone** after flashing a stock image, which contains only OpenWrt's standard packages. Kept by Attended Sysupgrade. |

**After flashing a stock image**, the VPN is down until the packages are back.
Run the [install command](#install) again, choose `1` (Run setup again) and
press Enter at every question. It reinstalls the packages and changes nothing
else: the keys and clients are the same, so your devices reconnect without
scanning a new QR code.

**Attended Sysupgrade** (the LuCI app, `owut` or `auc`) builds a firmware
image that includes the packages you have installed, so the VPN should come
back by itself. This route is untested here.

**Rollback after an upgrade to a newer release.** The snapshot from before the
first install holds settings as the older release wrote them, and releases
store some settings differently. Rollback tells you when the snapshot comes
from another release, for example
`The snapshot was taken on OpenWrt 24.10.8, and this router now runs 25.12.7.`
Use uninstall instead in that case.

**If you installed only the LuCI page**, its files are kept as well. A stock
image removes your WireGuard packages, which you reinstall the way you
installed them; then run the page-only command again, which puts back
`luci-proto-wireguard` if it is missing.

## DuckDNS

DuckDNS is a free DDNS service, and the one this installer recommends.

1. Open https://www.duckdns.org and sign in with one of the accounts it offers.
2. Add a subdomain: type a name, such as `myhome`, and add it. Your address is
   then `myhome.duckdns.org`.
3. Copy the token shown on the same page.
4. Run the installer and choose `1` at the DDNS question. Enter the subdomain
   (`myhome`; the full `myhome.duckdns.org` is accepted too) and paste the
   token.

Before it changes any network setting, the installer starts the updater and
waits up to 90 seconds for DuckDNS to accept the update. It then reports one of
three results:

- `DDNS works: myhome.duckdns.org points to <your IP>.`
- DuckDNS accepted the update, but the name does not resolve to your IP yet.
  DNS changes can take a few minutes; the setup continues.
- DuckDNS did not accept the update. It shows the last lines of the updater's
  log, with the token hidden, and offers: try again (type a new token, or
  Enter to keep it), keep these settings and continue, or skip DDNS.

On a second run with unchanged DDNS answers, the check is skipped and the
script says `DDNS settings for <name> are unchanged.`

If your router's WAN address is not public (it sits behind a modem), the
updater learns your public IP from https://checkip.amazonaws.com/ every 10
minutes.

## Cloudflare prerequisites

Use this if your domain's DNS is hosted at Cloudflare. The updater only
changes an existing record, so set these up before running the installer:

1. **An A record that already exists** for the hostname clients will use, such
   as `vpn.example.com`. Any IPv4 address will do; the updater replaces it.
2. **Proxy status "DNS only"** (grey cloud) on that record, not "Proxied".
   Cloudflare's proxy does not carry WireGuard traffic, and a proxied name
   resolves to Cloudflare's addresses instead of yours.
3. **An API token** with these two permissions, limited to that zone:
   - Zone > Zone > Read
   - Zone > DNS > Edit

   Create it in the Cloudflare dashboard under My Profile > API Tokens, as a
   custom token. Copy it when it is shown; Cloudflare shows it only once.
4. **The hostname and the zone.** The zone is the domain as it appears in your
   Cloudflare account, such as `example.com`. The installer suggests the last
   two parts of the hostname; change it if your domain has more, such as
   `example.co.uk`. The hostname can also be the zone itself.

Then choose `2` at the DDNS question and enter the hostname, the zone and the
token. The installer checks the update the same way as for DuckDNS, with two
extra hints when Cloudflare refuses it:

- `Cloudflare has no A record for <hostname>. Create one set to DNS only, then try again.`
- `Cloudflare did not find the zone with this token. Check the zone and the token's Zone:Read and DNS:Edit permissions.`

If the update is accepted but the name does not resolve to your IP, check that
the record is set to DNS only.

## Port forwarding and CGNAT

Clients on the internet must be able to reach your router on the WireGuard
port over UDP. The installer always opens that port on the OpenWrt router
itself (the `Allow-WireGuard` firewall rule). Whether anything more is needed
depends on what sits between the OpenWrt router and the internet; the
installer looks at the router's WAN address and tells you which case you are
in.

**You do not need a static IP address.** On most home connections the public
address changes from time to time, and that is fine: a DDNS name follows it,
and clients connect to the name. That is what the DuckDNS and Cloudflare
options in the installer are for.

**The WAN address is private** (10.x.x.x, 172.16.x.x to 172.31.x.x, or
192.168.x.x). Your OpenWrt router sits behind your internet provider's router
(the box they supplied, often called the modem), and that box holds the public
address. There are two ways to deal with this.

**Recommended: put the provider's router in bridge mode**, if it has one and it
is not already set. Some providers call it modem mode or IP passthrough. The
box then only passes the connection through, and the OpenWrt router gets the
public address directly. With no second router in the way there is nothing to
forward: the port the installer opened on the OpenWrt router is all that is
needed, and traffic is no longer translated twice. Before you switch:

- The provider's router stops routing and usually switches its own Wi-Fi off,
  so everything must be connected through the OpenWrt router.
- On some connections the OpenWrt router then needs your provider's login
  details on its WAN (PPPoE). Your provider's support pages say whether yours
  does.

Do this before running the installer if you can. If you switch afterwards, run
the installer again; it keeps your keys and clients.

**If bridge mode is not an option, forward the port.** On the provider's
router:

1. Forward **UDP** port **51820** (or the port you chose) to the OpenWrt
   router's WAN address. The installer prints both, for example:
   `On that modem, forward UDP port 51820 to 192.168.0.2`.
   Use the same port number outside and inside if you can.
2. Make sure it always gives the OpenWrt router that address, for example with
   a DHCP reservation. If the address changes, the forward stops working.

If you can only forward a different outside port, add it to the address
clients connect to, such as `myhome.duckdns.org:51999`, under Client settings
in LuCI (or at the `Address clients connect to` question when you skip DDNS).

**UPnP is not needed.** UPnP (and the similar NAT-PMP) lets any device on
your network open ports on a router by itself. This installer does not use
it: the WireGuard port is opened by one fixed rule, as described above. If
nothing else at home relies on UPnP (some game consoles and apps do), turning
it off on your provider's router is the safer setting, because it stops
devices and programs on your network from exposing themselves to the internet
without asking you. OpenWrt does not include UPnP unless you install it.

Also check the provider router's own WAN or internet address in its admin
page. If it is in 100.64.0.0 to 100.127.255.255, or differs from the public IP
the installer looked up (if you let it), the provider's router is itself
behind CGNAT, and neither bridge mode nor a forward will help; read on.

**The WAN address is in 100.64.0.0/10** (100.64.x.x to 100.127.x.x). This is
CGNAT (carrier-grade NAT): your internet provider shares one public IPv4
address among many customers, so nobody can open a port on it for you, and
port forwarding cannot work. A DDNS name does not help here either, because
there is no address of your own for it to point to. Your options:

- **Ask your provider to take you off CGNAT**, that is, to give you a public
  IPv4 address of your own. An ordinary one that changes is enough; you do not
  need to pay for a static IP. Some providers do this on request. Afterwards,
  run the installer again.
- **Use IPv6**, if your provider gives you IPv6 and the networks your devices
  connect from have it too. The installer does not set this up and it is
  untested here: the address clients connect to would have to be an IPv6
  address or a hostname with an AAAA record, entered under Client settings in
  LuCI.
- **Use a relay**: a machine with a public address, such as a small rented
  server, or a service built for reaching devices behind NAT. This is outside
  what this installer does.

**The WAN has no IPv4 address.** The installer says so and continues, but
clients may not be able to connect. Check that the WAN is connected; if your
connection is IPv6 only, the CGNAT options above apply.

## Networks on the same range as your home

Many networks use the same few address ranges. A stock OpenWrt router gives
your home the addresses 192.168.1.0 to 192.168.1.255, written
`192.168.1.0/24`, and plenty of hotels, offices and other homes use exactly
that range. When a device connects to your VPN from such a network, two
things go wrong:

- **Home devices do not answer.** A device sends each packet by the most
  specific route it has, that is, the one covering the fewest addresses. The
  network the device is on has a route for exactly `192.168.1.0/24`, and with
  full tunnel the VPN's route covers every address. So the internet works
  through the VPN, but a packet for `192.168.1.10` stays on the network the
  device is on, where your home device is not. With home only, the VPN's
  route for your home is the same size as that network's, and which of the
  two wins depends on the device.
- **DNS asks the wrong router.** A DNS server set to your router's LAN
  address, such as `192.168.1.1`, is somebody else's router on such a
  network.

**What the installer asks.** When your home LAN uses or includes 192.168.0.x,
192.168.1.x or 10.0.0.x, the installer explains the problem and asks:

    Your home network 192.168.1.0/24 uses a range many other networks use too.
    From such a network a VPN client reaches the internet but not your home devices.
    Listing your home network in client profiles as 192.168.1.0/25, 192.168.1.128/25 keeps it reachable.
    While the VPN is on, that network's own devices in this range are then out of reach.
    Details: https://github.com/harshyadav-bd/wireview-openwrt#networks-on-the-same-range-as-your-home
    Add your home network to every client profile? [Y/n]:

A client profile is the config a device gets from the QR code or the
download. If you answer `y`, the installer stores your home LAN, written as
its two halves, in the option `client_extra_ips` (see
[What it changes on the router](#what-it-changes-on-the-router)). Every config
generated afterwards, from the installer's QR code and from the LuCI page
alike, lists the halves among the addresses the device sends through the VPN:

    AllowedIPs = 0.0.0.0/0, ::/0, 192.168.1.0/25, 192.168.1.128/25

With home only, the line is
`AllowedIPs = 192.168.1.0/24, 10.9.0.0/24, 192.168.1.0/25, 192.168.1.128/25`.

`192.168.1.0/25` is the lower half of the home LAN (192.168.1.0 to
192.168.1.127) and `192.168.1.128/25` is the upper half (192.168.1.128 to
192.168.1.255). Each half is more specific than the other network's
`192.168.1.0/24`, so the device sends traffic for your home devices through
the VPN. The tests check this with a Linux client; phones and the WireGuard
desktop apps have not been tried with it.

If you answer `n`, nothing is stored and configs do not list the halves. The
question is not asked when your home LAN is on another range.

**What it costs.** Listing the whole home LAN has two costs:

- On a network that uses the same range, that network's own devices in the
  range are out of reach while the VPN is on: a printer, the page of that
  network's router, or a sign-in page served from that router's address. Turn
  the VPN off for as long as you need one of them.
- At home with the VPN left on, traffic to your home devices goes through the
  router instead of directly.

**Changing it.** Open Client settings in LuCI (see
[Managing clients in LuCI](#managing-clients-in-luci)) and edit **Extra
addresses**. For example, replace the halves with the single devices you need
away from home, such as `192.168.1.10`; the costs above then apply to those
addresses only. The installer keeps a value you changed there and does not
ask the question again. It says, for example:

    Client profiles also list 192.168.1.10 (set under Client settings in LuCI; kept).

If you clear the field instead, a later run of the installer asks the question
again, with `N` as its default.

**Devices already set up** keep working with the config they have. To give one
the extra addresses, open **QR / Config** in LuCI and scan or download its
config again.

**If your home LAN's range changes later,** the stored value still describes
the old range. It is no longer the two halves of your LAN, so the installer
treats it as a value you chose and keeps it. Edit **Extra addresses** under
Client settings to match the new range.

**DNS.** Whatever you answer, configs name the router's VPN address, such as
`10.9.0.1`, as the DNS server, not its LAN address. The VPN address is not in
your home LAN's range, so a network on that range does not get in its way.
Another DNS server you set yourself under Client settings is kept. If nothing
on the router answers DNS on the VPN address (on stock OpenWrt something
does), the installer uses the LAN address and says so, for example:

    Nothing answers DNS on 10.9.0.1, so client profiles use 192.168.1.1 for DNS.

With the halves listed, the LAN address is reached through the VPN as well.

For an interface the installer did not set up, the LuCI page names the
interface's own address as the DNS server unless one is set under Client
settings.

## Managing clients in LuCI

After installing, log out of LuCI and log back in, then open
**VPN > WireGuard Clients**:

<img src="docs/screenshots/luci-menu.png" alt="The LuCI menu bar with VPN open, showing the WireGuard Clients entry" width="682">

The page (pictured at the top of this README) lists every WireGuard interface
on the router and its clients:

- **Client**: the name, with a dot that is green while the client is
  connected. A connected client sends a keepalive every 25 seconds, so the dot
  turns grey about a minute after it disconnects. For its first minute on the
  page, it goes by the last handshake instead.
- **Address**, **Last handshake** and **Down / Up** (data sent to and received
  from the client).
- **QR / Config** shows the QR code again and offers **Download config** (a
  `.conf` file for the WireGuard desktop apps). It is disabled for clients
  whose private key is not stored on the router, such as clients you created
  elsewhere.
- **Disable / Enable** cuts a client off without deleting it.
- **Delete** removes a client; its config stops working.
- **Add client** asks for a name, gives the client the next free address and
  shows its QR code.
- **Client settings** sets, for the configs the page generates: the public
  address clients connect to (`client_endpoint`), the DNS server
  (`client_dns`), extra addresses that clients also send through the VPN
  (`client_extra_ips`), and whether they send all traffic or home network
  traffic only (`client_home_only`). **Extra addresses** takes IPv4 addresses
  or networks, such as `192.168.1.10` or `192.168.1.0/25`, separated by commas
  or spaces; clearing the field removes the setting. See
  [Networks on the same range as your home](#networks-on-the-same-range-as-your-home)
  for what it is for. These apply the next time you scan or download a
  config; devices already set up keep their old settings.

The page refuses to save while LuCI has other unsaved changes; apply or revert
those first. It updates every 5 seconds.

To remove only the page and keep the VPN, run
`sh wg-clients-install.sh remove` with a copy of that file from this
repository. Your clients keep working.

## Troubleshooting

The installer writes its messages (not the questions or the QR code), plus
the output of the package manager and services, to
**`/tmp/wg-install.log`**. That file is in RAM, so read it before rebooting.
The DDNS updater's own log is **`/var/log/ddns/wgi_ddns.log`**.

When something fails before `Apply?`, the script prints `Error: ...` and
`Nothing was changed.` When it fails after, it restores the backup and prints
`Your previous settings were restored from <backup>.` If even that fails, it
prints the command to restore by hand:

    tar -xzf /etc/wg-installer/backups/config-<date>.tar.gz -C / && reboot

Messages you may see, and what to do:

| Message | What to do |
|---|---|
| `This script asks questions, so it cannot be piped into sh.` | Use the install command exactly as shown above. |
| `Run this as root.` | Log in as `root`. |
| `This does not look like OpenWrt (no /etc/openwrt_release).` | The script only runs on OpenWrt. |
| `Neither apk nor opkg was found.` | The script needs OpenWrt's package manager. |
| `There are unsaved settings changes. ...` | Apply or revert them in LuCI (top right), or list them with `uci changes`, then run the script again. |
| `No firewall zone contains the lan network.` (or `wan`) | The firewall has no zone for that network. Fix it under Network > Firewall, then run again. |
| `Firewall zones named vpn and wgvpn already exist. ...` | Rename one of those zones, then run again. |
| `Only N KB free in /overlay; the packages need about 2048 KB.` | Free space on the router (remove unused packages), then run again. |
| `No answer (end of input).` | The input ended mid-question, for example because the SSH session closed. Nothing was changed if this happened before `Apply?`. |
| `Installing packages failed. See /tmp/wg-install.log.` or `Package X did not install.` | The settings were restored. Read the log: usually the router could not reach the package server, or is out of space. A failed download is often temporary, so run the installer again. |
| `<provider> did not accept the update.` | See [DuckDNS](#duckdns) or [Cloudflare prerequisites](#cloudflare-prerequisites). Choose `1` to retype the token, `2` to keep the settings and continue, or `3` to skip DDNS and choose another address. |
| `... accepted the update ..., but <name> does not resolve to it yet.` | Wait a few minutes. For Cloudflare, check that the record is set to DNS only. |
| `A client named "X" exists, but its private key is not stored on the router.` | Choose another name. |
| `wg0 did not come up listening on UDP port N. Another program may be using that port.` or `The firewall did not accept the new rules.` | The settings were restored. Run again and choose another port, or see in the log what the network and firewall reported. |
| `Could not download the LuCI page.` or `... does not match the version this installer expects.` | The VPN works without the page. Run the installer again later, with the same install command, to retry. |
| `The QR code needs a terminal at least N columns wide.` or `This terminal is N columns wide and the QR code needs M.` | If the code looks broken, widen the terminal window and run again, or open VPN > WireGuard Clients in LuCI and use QR / Config. A stock router cannot measure the terminal, so the first message is printed every time. |
| `The snapshot from before the first install is missing, so rollback is not possible.` | Use uninstall instead. |
| `The snapshot was taken on OpenWrt X, and this router now runs Y.` or `The snapshot does not record which OpenWrt release it was taken on ...` | The firmware was upgraded since the first install, or may have been. Answer `n` and use uninstall instead. See [Firmware upgrades](#firmware-upgrades). |
| `Your router's WAN address ... is private` or `... your provider uses CGNAT` | See [Port forwarding and CGNAT](#port-forwarding-and-cgnat). |

If a client never shows a handshake (in LuCI, or with `wg show` on the
router), its traffic is not reaching the router on the WireGuard port; see
[Port forwarding and CGNAT](#port-forwarding-and-cgnat).

If the internet works through the VPN but your home devices do not answer,
the network the device is on may use the same range as your home; see
[Networks on the same range as your home](#networks-on-the-same-range-as-your-home).

## What is tested and what is not

The end-to-end tests run the installer in virtual machines (QEMU) with the
official x86-64 images of OpenWrt 24.10.8 and 25.12.7. A WireGuard client in a
second virtual machine connects with the config decoded from the QR code on
the router's terminal.

Tested on both releases:

- A fresh install with all traffic through the VPN and with home network
  traffic only; a second run; rollback and uninstall.
- An existing WireGuard interface from elsewhere, which is left untouched.
- Subnet clashes; private, CGNAT and public WAN addresses.
- A Linux client whose own network uses the same range as the home LAN (the
  `lan-clash` scenario): a home device does not answer without the extra
  addresses, and answers with them, whether they cover the whole LAN or that
  one device.
- Bad input, input ending mid-question, and the script piped into `sh`.
- A failure forced in the middle of applying, after which the backup is
  restored.
- Downloading the LuCI page from this repository and checking its hash.
- A real firmware upgrade with a stock image of the same release, and from
  24.10.8 to 25.12.7, followed by running the installer again.

Not tested:

- **DDNS against the real DuckDNS and Cloudflare services.** The tests run the
  real OpenWrt DDNS update scripts against a local mock of the two services
  (`tests/mock_ddns.py`), so they cover the installer's side only: what it
  writes, how it reads the updater's results, and what it tells you.
- **Router hardware and real internet connections.** Everything ran on
  emulated x86-64 machines, so port forwarding on a real modem, bridge mode and
  CGNAT at a real provider are described from how they work, not from a test.
- **Phones and the WireGuard desktop apps on a network that uses the same
  range as the home LAN.** The test for this uses a Linux client in a virtual
  machine. Whether the WireGuard apps for phones and desktop computers handle
  the extra addresses the same way has not been tried.
- Attended Sysupgrade, other OpenWrt releases, IPv6 endpoints and the relay
  setups mentioned under CGNAT.

## Running the tests

The tests run on a computer, not on the router. They need `qemu`,
`shellcheck`, `zbar` (for `zbarimg`), `dash` and Python 3.11 or newer, plus
`openssl` for the DDNS mock. On macOS with Homebrew:

    brew install qemu shellcheck zbar

Static checks and unit tests (the unit tests load the installer's functions
without running it):

    shellcheck -s sh wg-install.sh wg-clients-install.sh
    dash tests/unit.sh

On a router, with `wg-install.sh`, `wg-clients-install.sh` and `tests/` copied
to it in the same layout, `sh tests/unit.sh` runs the same tests under BusyBox
ash.

End-to-end tests:

    python3 tests/test_e2e.py

The first run downloads the official OpenWrt x86-64 images for 24.10.8 and
25.12.7, checks them against pinned SHA-256 checksums and against the
`sha256sums` file published next to them, and keeps them in `tests/.cache/`.
Each scenario starts its own virtual machines: the router, where the installer
is typed into as a person would; where needed a WireGuard client and a host on
the router's LAN. The routers download real packages from OpenWrt's servers,
and the upgrade scenarios download firmware images, so the tests need internet
access, and a failed download fails the scenario.

Useful options:

    python3 tests/test_e2e.py --list                 # the scenarios
    python3 tests/test_e2e.py -s rollback -r 24.10   # one scenario, one release
    python3 tests/test_e2e.py -j 4                   # four scenarios at a time (default 6)

A virtual router boots in about 20 seconds on an Apple Silicon Mac, where the
x86-64 machines run under software emulation, and a full run takes 10 to 15
minutes. Keep the computer awake for the duration; on macOS, start the run
with `caffeinate -i` in front.

A scenario that fails in a full run and passes when run alone points at the
computer, not the installer. The cause seen so far is a computer too busy to
run the virtual machines at speed, where the tests' timing no longer holds.
Use a lower `-j` in that case.

## License

MIT. See [LICENSE](LICENSE).
