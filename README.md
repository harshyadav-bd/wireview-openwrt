# WireView: a simple UI for managing WireGuard on OpenWrt

WireView is a web UI for managing a WireGuard VPN server on an OpenWrt router.
It adds one page to LuCI, OpenWrt's web interface. There you add a client by
typing a name and scanning a QR code, see who is connected, and disable or
delete a client with a button.

- **No WireGuard on the router yet?** [One command](#install) sets up the
  whole server (packages, VPN interface, firewall and, if you want, a DDNS
  name) and installs WireView with it.
- **Already running WireGuard?**
  [Install only WireView](#already-have-wireguard-install-only-wireview). It
  works with the interfaces and clients you have.

<img src="docs/screenshots/luci-clients-page.png" alt="WireView in LuCI on OpenWrt: the WireGuard Clients page with two clients, green online dots, their VPN addresses, last handshake, data use, and buttons for QR / Config, Disable and Delete">

## What WireView does

- **Add a client in seconds.** Type a name. WireView generates the keys, gives
  the client the next free VPN address and shows a QR code to scan with the
  WireGuard app.
- **See who is connected.** Every client has a dot that is green while it is
  connected, its last handshake and its data use. The page refreshes every
  5 seconds.
- **Get a client's QR code or config file again at any time.** The QR code is
  for phones, the `.conf` file for the WireGuard desktop apps.
- **Disable, enable or delete a client.** The change applies straight away,
  normally without interrupting the other clients.
- **Choose what clients send through the VPN.** Everything (full tunnel) or
  only traffic for your home network (split tunnel), along with the DNS server
  and the address clients connect to.
- **Part of LuCI, not another service.** No Docker, no extra program running
  on the router, no separate port or password. WireView sits behind LuCI's own
  login and looks like the rest of it. Clients are stored as ordinary
  WireGuard peers in OpenWrt's own settings, so they keep working if you
  remove WireView.

## Why we built it

WireGuard runs well on OpenWrt, but looking after it is less intuitive than it
should be. In stock LuCI, clients are peers on a tab inside the interface's
edit dialog under Network > Interfaces. For each one you generate a key pair,
pick an address nobody else uses and fill in the allowed IPs yourself. The QR
code is behind one more dialog, a change can need a restart of the interface
before it takes effect, and who is connected is shown on a different page
(Status > WireGuard). It all works, but it is a lot of steps to let a new
phone in.

WireView puts those jobs on one page. If you have used wg-easy, it is the same
idea, built as a LuCI page.

Getting to a working server in the first place is a chore of its own:
packages, the VPN interface, a firewall zone and rule, DDNS, port forwarding.
So WireView comes with an installer that does that setup end to end with one
command.

## Install

Both ways need OpenWrt 24.10 or 25.12 with LuCI; other releases are untested.
Log in to the router over SSH as root (for example `ssh root@192.168.1.1`)
and run one of the two commands below.

### Set up WireGuard and WireView with one command

For a router that has no WireGuard server yet:

    wget -O /tmp/wg.sh https://raw.githubusercontent.com/harshyadav-bd/wireview-openwrt/main/wg-install.sh && sh /tmp/wg.sh

The installer sets up the packages, the VPN interface and the firewall, and
installs WireView. It can also set up a DDNS name. It asks a few questions and
then lists every change it is about to make. Nothing on the router changes
until you confirm at `Apply? [Y/n]`. At the end it prints the first client's
QR code in the terminal, ready to scan with the WireGuard app.

You need:

- Internet access from the router and about 2 MB free space.
- No unsaved settings changes pending in LuCI.

The installer is tested in virtual machines with the official x86-64 images of
OpenWrt 24.10.8 and 25.12.7, not on router hardware, and its DDNS setup against
a local stand-in for DuckDNS and Cloudflare, not the real services.

#### What it asks

Press Enter to accept the default.

| Question | Default | Notes |
|---|---|---|
| WireGuard UDP port | `51820` | |
| VPN subnet | `10.9.0.0/24` | A private range the router does not use yet. If the default is taken, the next free one is offered. |
| Full tunnel or home only | `full` | `full` sends everything a client does through your home. `home` sends only traffic for your home network. You can change this later in LuCI. |
| Add your home network to every client profile? | `Y` | Asked only when your home LAN is on a very common range. See [Networks on the same range as your home](#networks-on-the-same-range-as-your-home). |
| First client name | `phone` | |
| DDNS | Skip | DuckDNS, Cloudflare, a hostname you already have, or skip. See [DDNS](#ddns). |

### Already have WireGuard? Install only WireView

If the router already runs a WireGuard server and you only want WireView for
managing its clients, run this instead:

    wget -O /tmp/wg-clients.sh https://raw.githubusercontent.com/harshyadav-bd/wireview-openwrt/main/wg-clients-install.sh && sh /tmp/wg-clients.sh

It asks nothing and changes no settings; it only adds WireView (and
`luci-proto-wireguard`, if missing). Afterwards, open **Client settings** in
WireView once to check the public address clients connect to.
**QR / Config** works only for clients whose private key is stored on the
router, which includes every client you add through WireView.

`sh /tmp/wg-clients.sh remove` takes WireView off again and leaves your
clients alone.

Do not use the full installer for this: it would set up a second WireGuard
interface beside the one you have.

## Using WireView

WireView is in LuCI's menu as **VPN > WireGuard Clients**. After installing,
log out of LuCI and log back in, then open it:

<img src="docs/screenshots/luci-menu.png" alt="The LuCI menu bar with VPN open, showing the WireGuard Clients entry" width="682">

- **Add client** asks for a name and shows the new client's QR code.
- **QR / Config** shows a client's QR code again and offers its `.conf` file
  for the WireGuard desktop apps.
- **Disable / Enable** cuts a client off without deleting it.
- **Delete** removes a client; its config stops working.
- **Client settings** sets what new configs contain: the address clients
  connect to, the DNS server, extra addresses to send through the VPN, and
  full tunnel or home only. Devices already set up keep their old settings
  until they scan or download their config again.

The dot next to a client is green while it is connected. A router with more
than one WireGuard interface gets a list of clients for each.

## DDNS

On most home connections the public IP address changes from time to time. A
DDNS name, such as `myhome.duckdns.org`, follows it, so clients keep working
and you do not need a static IP address. The installer checks that the name
updates before it changes any network setting.

A token is visible on screen while you type or paste it.

If you skip DDNS, clients connect to the router's public IP address. When the
router cannot see that address itself, the installer offers to look it up and
asks you to confirm it.

### DuckDNS

Free, and the simplest choice. Sign in at https://www.duckdns.org, add a
subdomain such as `myhome`, and copy the token shown on the same page. Then
choose `1` at the DDNS question and enter both.

### Cloudflare prerequisites

Use this if your domain's DNS is hosted at Cloudflare. Set these up before
running the installer:

1. **An A record** for the hostname clients will use, such as
   `vpn.example.com`. Any IPv4 address will do; the updater replaces it.
2. **Proxy status "DNS only"** (grey cloud) on that record. Cloudflare's proxy
   does not carry WireGuard traffic.
3. **An API token** limited to that zone, with the permissions
   Zone > Zone > Read and Zone > DNS > Edit. Create it as a custom token
   under My Profile > API Tokens. Cloudflare shows it only once.

Then choose `2` at the DDNS question and enter the hostname, the zone (the
domain as it appears in your Cloudflare account, such as `example.com`) and
the token.

## Port forwarding and CGNAT

Clients must be able to reach your router on the WireGuard port over UDP. The
installer opens that port on the OpenWrt router and tells you, from the
router's WAN address, whether anything more is needed.

**The WAN address is public.** Nothing more to do.

**The WAN address is private** (10.x.x.x, 172.16.x.x to 172.31.x.x, or
192.168.x.x). The OpenWrt router sits behind your internet provider's router.
Either:

- **Put the provider's router in bridge mode** (also called modem mode or IP
  passthrough). This is the better option: the OpenWrt router then gets the
  public address itself. The provider's router stops routing and usually
  turns its Wi-Fi off, and on some connections the OpenWrt router then needs
  your provider's login details (PPPoE). Run the installer again afterwards;
  it keeps your keys and clients.
- **Or forward the port.** On the provider's router, forward the UDP port
  (51820 unless you chose another) to the OpenWrt router's WAN address, and
  reserve that address for it so the forward keeps working. The installer
  prints both the port and the address. If the outside port has to differ,
  add it to the address under Client settings in LuCI, such as
  `myhome.duckdns.org:51999`.

If neither works, check the provider router's own internet address: when it is
in the range below, the next case applies.

**The WAN address is in 100.64.x.x to 100.127.x.x.** This is CGNAT: your
provider shares one public address among many customers, so port forwarding
cannot work and a DDNS name does not help. Ask your provider for a public
IPv4 address of your own; an ordinary one that changes is enough. Otherwise
you need IPv6 or a relay with a public address, which this installer does not
set up.

## Networks on the same range as your home

Many networks use the same few address ranges. If your home LAN is
`192.168.1.0/24` and you connect to the VPN from a hotel or office that uses
the same range, the internet works through the VPN but your home devices do
not answer: the device looks for them on the network it is on.

When your home LAN uses 192.168.0.x, 192.168.1.x or 10.0.0.x, the installer
asks `Add your home network to every client profile?`. If you answer `y`,
client configs list your home LAN as two halves, such as `192.168.1.0/25` and
`192.168.1.128/25`. These are more specific than the other network's range, so
traffic for your home devices goes through the VPN. This is tested with a
Linux client; phones and the WireGuard desktop apps have not been tried.

The cost: while the VPN is on, the other network's own devices in that range
are out of reach, such as a printer or a sign-in page. Turn the VPN off for as
long as you need one of them.

To change it later, edit **Extra addresses** under Client settings in LuCI.
For example, replace the halves with only the devices you need away from home,
such as `192.168.1.10`. Devices already set up need to scan their QR code
again to get the change.

## Running it again, rollback and uninstall

Run the setup command again and the script offers a menu. You can also go
straight to rollback or uninstall:

    sh /tmp/wg.sh rollback
    sh /tmp/wg.sh uninstall

- **Run setup again** asks the same questions with your current answers as
  defaults, and keeps the server keys and every client. If you change the port
  or the address clients connect to, existing clients need a new QR code.
- **Uninstall** removes only what the installer added: the VPN interface and
  its clients, the firewall zone and rule, the DDNS entry and WireView.
  It asks whether to remove the packages too. Everything else stays.
- **Rollback** puts every settings file back exactly as it was before the
  first install. **Other changes you made since (Wi-Fi, LAN, port
  forwards...) are undone too.** Reboot afterwards. If you have upgraded to a
  newer OpenWrt release since the first install, use uninstall instead.

## Firmware upgrades

A firmware upgrade that keeps settings keeps the VPN settings, keys, clients
and WireView. A stock image does not contain the WireGuard packages, though,
so the VPN is down until they are back: run the
[setup command](#set-up-wireguard-and-wireview-with-one-command) again,
choose `1` (Run setup again) and press Enter at every question. Your devices
reconnect without a new QR code.

Attended Sysupgrade keeps installed packages, so the VPN should come back by
itself. This route is untested.

## Good to know

- WireGuard interfaces the installer did not create are never modified.
- VPN clients can reach the router itself, including LuCI and SSH.
- Client private keys are stored on the router, so that WireView can show a
  QR code again later.
- Before each change, the installer saves a copy of `/etc/config` in
  `/etc/wg-installer/backups/`. **The backups contain the VPN's private keys
  and any DDNS token.** To delete them:

      rm -rf /etc/wg-installer /lib/upgrade/keep.d/wg-installer

## Troubleshooting

The installer logs to `/tmp/wg-install.log`. That file is lost on reboot, so
read it first. The DDNS updater's log is `/var/log/ddns/wgi_ddns.log`.

If something fails while applying, the installer restores your settings from
its backup and says so. If even that fails, it prints the command to restore
by hand:

    tar -xzf /etc/wg-installer/backups/config-<date>.tar.gz -C / && reboot

- **A client never shows a handshake.** Its traffic is not reaching the
  router; see [Port forwarding and CGNAT](#port-forwarding-and-cgnat).
- **The internet works through the VPN but home devices do not answer.** See
  [Networks on the same range as your home](#networks-on-the-same-range-as-your-home).
- **The QR code looks broken.** Widen the terminal window and run the
  installer again, or use QR / Config in WireView.
- **Installing packages failed.** Usually the router could not reach the
  package server or is out of space. Your settings were restored; run the
  installer again.

## License

MIT. See [LICENSE](LICENSE).
