#!/bin/sh
# Unit tests for the pure functions in wg-install.sh.
# Run with: dash tests/unit.sh   (or sh tests/unit.sh on the router, BusyBox ash)
# Exits non-zero if any test fails.
#
# SC3043: "local", as in wg-install.sh. SC2016: hostile inputs such as '$(reboot)'
# are meant literally. SC2034: variables set here are read by the sourced functions.
# shellcheck disable=SC3043,SC2016,SC2034

ROOT=$(cd "$(dirname "$0")/.." && pwd)
# Load the functions without running main (see the last line of wg-install.sh).
WGI_SOURCED=1
# shellcheck source=/dev/null
. "$ROOT/wg-install.sh"
LOG=/dev/null

COUNT=0
FAILS=0
NL='
'
TAB='	'

# Test names can hold hostile input; newlines and tabs are shown as \n and \t.
show() {
	printf '%s\n' "$1" | awk 'NR > 1 { printf "\\n" } { gsub(/\t/, "\\t"); printf "%s", $0 } END { print "" }'
}

pass() {
	COUNT=$((COUNT + 1))
	show "ok   $1"
}

flunk() {
	COUNT=$((COUNT + 1))
	FAILS=$((FAILS + 1))
	show "FAIL $1"
}

# name expected actual
eq() {
	if [ "$2" = "$3" ]; then
		pass "$1"
	else
		flunk "$1: expected [$2], got [$3]"
	fi
}

# name command...: the command must succeed
accepts() {
	local name="$1"
	shift
	if "$@"; then pass "$name"; else flunk "$name: expected success"; fi
}

# name command...: the command must fail
rejects() {
	local name="$1"
	shift
	if "$@"; then flunk "$name: expected failure"; else pass "$name"; fi
}

TMP=$(mktemp -d "${TMPDIR:-/tmp}/wg-unit.XXXXXX") || exit 1
trap 'rm -rf "$TMP"' EXIT

# ---- IPv4 helper: parsing -------------------------------------------------------

for v in 10.9.0.0/24 0.0.0.0 255.255.255.255/32 1.2.3.4/0 192.168.1.1; do
	accepts "ip4 valid $v" ip4 valid "$v"
done
for v in 256.1.1.1 1.2.3 1.2.3.4.5 01.2.3.4 1.2.3.4/33 1.2.3.4/ 1.2.3.4/024 \
	1.2.3.4/24/1 1..2.3 .1.2.3 -v -- 1.2.3.4x; do
	rejects "ip4 valid rejects $v" ip4 valid "$v"
done
rejects "ip4 valid rejects empty" ip4 valid ""
rejects "ip4 valid rejects trailing space" ip4 valid "1.2.3.4 "
rejects "ip4 valid rejects newline" ip4 valid "1.2.3.4${NL}5.6.7.8"
rejects "ip4 valid rejects command text" ip4 valid '$(reboot)'

# ---- IPv4 helper: network and broadcast -----------------------------------------

eq "net 10.9.0.5/24" 10.9.0.0/24 "$(ip4 net 10.9.0.5/24)"
eq "net 172.20.5.4/12" 172.16.0.0/12 "$(ip4 net 172.20.5.4/12)"
eq "net 1.2.3.4/0" 0.0.0.0/0 "$(ip4 net 1.2.3.4/0)"
eq "net of a host" 192.168.1.1/32 "$(ip4 net 192.168.1.1)"
eq "range 10.9.0.0/24" "10.9.0.0 10.9.0.255" "$(ip4 range 10.9.0.0/24)"
eq "range 192.168.1.1/24" "192.168.1.0 192.168.1.255" "$(ip4 range 192.168.1.1/24)"
eq "range 10.0.0.0/8" "10.0.0.0 10.255.255.255" "$(ip4 range 10.0.0.0/8)"
eq "range 0.0.0.0/0 (needs 32 unsigned bits)" "0.0.0.0 255.255.255.255" "$(ip4 range 0.0.0.0/0)"
eq "range 255.255.255.254/31" "255.255.255.254 255.255.255.255" "$(ip4 range 255.255.255.254/31)"
eq "range 10.9.0.6/30" "10.9.0.4 10.9.0.7" "$(ip4 range 10.9.0.6/30)"
eq "host 1 of 10.9.0.0/24" 10.9.0.1 "$(ip4 host 10.9.0.0/24 1)"

# ---- IPv4 helper: the two halves of a network ------------------------------------

HALVES="192.168.1.0/25, 192.168.1.128/25"
eq "halves 192.168.1.0/24" "$HALVES" "$(ip4 halves 192.168.1.0/24)"
eq "halves from a host address" "$HALVES" "$(ip4 halves 192.168.1.77/24)"
eq "halves 10.0.0.0/8" "10.0.0.0/9, 10.128.0.0/9" "$(ip4 halves 10.0.0.0/8)"
eq "halves 10.9.0.4/30" "10.9.0.4/31, 10.9.0.6/31" "$(ip4 halves 10.9.0.4/30)"
rejects "halves: a /32 has none" ip4 halves 192.168.1.1/32

# ---- IPv4 helper: classification, range edges -----------------------------------

check_class() {
	eq "class $1" "$2" "$(ip4 class "$1")"
}
check_class 9.255.255.255 public
check_class 10.0.0.0 private
check_class 10.255.255.255 private
check_class 11.0.0.0 public
check_class 172.15.255.255 public
check_class 172.16.0.0 private
check_class 172.31.255.255 private
check_class 172.32.0.0 public
check_class 192.167.255.255 public
check_class 192.168.0.0 private
check_class 192.168.255.255 private
check_class 192.169.0.0 public
check_class 100.63.255.255 public
check_class 100.64.0.0 cgnat
check_class 100.127.255.255 cgnat
check_class 100.128.0.0 public
check_class 203.0.113.7 public

# ---- IPv4 helper: overlap ---------------------------------------------------------

rejects "overlap: nothing used" ip4 overlap 10.9.0.0/24
rejects "overlap: separate LAN" ip4 overlap 10.9.0.0/24 192.168.1.0/24 127.0.0.0/8
accepts "overlap: same network" ip4 overlap 10.9.0.0/24 10.9.0.0/24
accepts "overlap: inside a larger route" ip4 overlap 10.9.0.0/24 10.0.0.0/8
accepts "overlap: contains a smaller one" ip4 overlap 10.9.0.0/16 10.9.3.0/24
accepts "overlap: last address" ip4 overlap 10.9.0.0/24 10.9.0.255
rejects "overlap: just after" ip4 overlap 10.9.0.0/24 10.9.1.0
rejects "overlap: just before" ip4 overlap 10.9.0.0/24 10.8.255.255
rejects "overlap: invalid entries ignored" ip4 overlap 10.9.0.0/24 10.9.0.300 10.9.0.0/40

for v in 192.168.1.1/24 192.168.0.1/24 192.168.0.0/16 10.0.0.1/24; do
	accepts "common LAN $v" lan_is_common "$v"
done
for v in 192.168.2.1/24 10.9.0.1/24 172.16.0.1/24; do
	rejects "common LAN rejects $v" lan_is_common "$v"
done
rejects "common LAN rejects empty" lan_is_common ""

# ---- IPv4 helper: next free /24 --------------------------------------------------

eq "next24: default free" 10.9.0.0/24 "$(ip4 next24 10.9.0.0/24 192.168.1.1/24 127.0.0.0/8)"
eq "next24: default taken" 10.9.1.0/24 "$(ip4 next24 10.9.0.0/24 10.9.0.0/24)"
eq "next24: host in default" 10.9.1.0/24 "$(ip4 next24 10.9.0.0/24 10.9.0.77)"
eq "next24: two taken" 10.9.2.0/24 "$(ip4 next24 10.9.0.0/24 10.9.1.0/24 10.9.0.0/24)"
eq "next24: /16 taken" 10.10.0.0/24 "$(ip4 next24 10.9.0.0/24 10.9.0.0/16)"
eq "next24: from LAN" 192.168.2.0/24 "$(ip4 next24 192.168.1.0/24 192.168.1.1/24)"
rejects "next24: whole 10/8 taken" ip4 next24 10.9.0.0/24 10.0.0.0/8
rejects "next24: end of 192.168/16" ip4 next24 192.168.255.0/24 192.168.255.0/24
rejects "next24: end of 172.16/12" ip4 next24 172.31.255.0/24 172.31.255.1

# ---- IPv4 helper: first free client address --------------------------------------

eq "nextfree: first client" 10.9.0.2 "$(ip4 nextfree 10.9.0.0/24 10.9.0.1)"
eq "nextfree: second client" 10.9.0.3 "$(ip4 nextfree 10.9.0.0/24 10.9.0.1 10.9.0.2/32)"
eq "nextfree: fills a gap" 10.9.0.3 "$(ip4 nextfree 10.9.0.0/24 10.9.0.1 10.9.0.2/32 10.9.0.4/32)"
eq "nextfree: server elsewhere" 10.9.0.1 "$(ip4 nextfree 10.9.0.0/24 10.9.0.9)"
eq "nextfree: same-size range ignored (as the page)" 10.9.0.2 "$(ip4 nextfree 10.9.0.0/24 10.9.0.1 10.9.0.0/24)"
eq "nextfree: /30" 10.9.0.6 "$(ip4 nextfree 10.9.0.4/30 10.9.0.5)"
rejects "nextfree: /30 full" ip4 nextfree 10.9.0.4/30 10.9.0.5 10.9.0.6/32
rejects "nextfree: /31 has no hosts" ip4 nextfree 10.9.0.4/31 10.9.0.4

# The installer's own allocation path: server is host 1, first client follows.
SUBNET=$(ip4 net 10.9.0.0/24)
SERVER_CIDR="$(ip4 host "$SUBNET" 1)/${SUBNET#*/}"
eq "server address" 10.9.0.1/24 "$SERVER_CIDR"

# find_client() against a stand-in for uci holding one client, "laptop".
# shellcheck disable=SC2329 # called by find_client
uci() {
	case "$*" in
	"-q -X show network")
		printf '%s\n' "network.wg0=interface" "network.wg0.proto='wireguard'" \
			"network.cfg1=wireguard_wg0" "network.cfg1.description='laptop'" \
			"network.cfg2=wireguard_wg1"
		;;
	"-q get network.cfg1.allowed_ips") echo "10.9.0.2/32 fd00::2/128" ;;
	"-q get network.cfg1.description") echo laptop ;;
	"-q get network.cfg1.private_key") echo "cfg1-private" ;;
	*) return 1 ;;
	esac
}
IF=wg0
CLIENT_NAME=phone
find_client
eq "find_client: new client gets the next address" "/10.9.0.3/32" "$CLIENT_SID/$CLIENT_ADDR"
CLIENT_NAME=laptop
find_client
eq "find_client: existing client is reused" "cfg1/10.9.0.2/32, fd00::2/128" "$CLIENT_SID/$CLIENT_ADDR"
unset -f uci

# ---- Validators ------------------------------------------------------------------

LONG40=$(printf '%040d' 0 | tr 0 a)
LONG41=$(printf '%041d' 0 | tr 0 a)
LONGHOST=$(printf '%0254d' 0 | tr 0 a)

for v in 1 80 51820 65535; do
	accepts "port $v" valid_port "$v"
done
for v in 0 00 051820 65536 99999 123456 -1 +1 1e3 " 1" "1 2" "1;reboot" '$(reboot)' "1${NL}2" 0x10; do
	rejects "port rejects [$v]" valid_port "$v"
done
rejects "port rejects empty" valid_port ""

for v in 10.9.0.0/24 172.16.0.0/16 192.168.200.0/30 10.9.0.5/24 172.31.0.0/16; do
	accepts "subnet $v" valid_subnet "$v"
done
for v in 8.8.8.0/24 100.64.0.0/24 172.15.0.0/16 172.32.0.0/16 10.9.0.0 10.0.0.0/8 10.9.0.0/15 \
	10.9.0.0/31 10.9.0.0/32 "10.9.0.0/24; reboot" "10.9.0.0/24 " -v '$(reboot)' "10.9.0.0/24${NL}" 10.9.0.0/024; do
	rejects "subnet rejects [$v]" valid_subnet "$v"
done
rejects "subnet rejects empty" valid_subnet ""

for v in phone "My Phone" a a_b-c_1 "Pixel 8 Pro" "$LONG40"; do
	accepts "name [$v]" valid_name "$v"
done
for v in "$LONG41" " lead" "trail " "a'b" 'a"b' "a;b" 'a$(x)' 'a`x`' "é" "a${TAB}b" "a${NL}b" a/b a.b a=b "a\\b"; do
	rejects "name rejects [$v]" valid_name "$v"
done
rejects "name rejects empty" valid_name ""

accepts "mode full" valid_mode full
accepts "mode home" valid_mode home
for v in FULL Full "full " h "full;x" "home${NL}" all; do
	rejects "mode rejects [$v]" valid_mode "$v"
done
rejects "mode rejects empty" valid_mode ""

for v in 1.2.3.4 vpn.example.com 1.2.3.4:51820 my-host.duckdns.org:443 localhost; do
	accepts "endpoint $v" valid_endpoint "$v"
done
for v in https://x a..b -a a- .a "a b" 1.2.3 300.1.1.1 x:0 x:65536 x: a:b:c "[::1]" '$(reboot)' \
	"a${NL}b" "$LONGHOST" "a;b" "a_b.com" 1234; do
	rejects "endpoint rejects [$v]" valid_endpoint "$v"
done
rejects "endpoint rejects empty" valid_endpoint ""

for v in 1 2 3 4; do
	accepts "choice $v" valid_choice "$v"
done
for v in 0 5 "" " 1" 1a; do
	rejects "choice rejects [$v]" valid_choice "$v"
done

KEY_A=yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
accepts "key" valid_key "$KEY_A"
rejects "key rejects 43 chars" valid_key "${KEY_A#y}"
rejects "key rejects no padding" valid_key "${KEY_A%=}k"
rejects "key rejects a space" valid_key "yAnz5TF lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
rejects "key rejects empty" valid_key ""

# ---- Endpoint formatting ---------------------------------------------------------

eq "endpoint: IP gets the port" 203.0.113.7:51820 "$(endpoint_format 203.0.113.7 51820)"
eq "endpoint: hostname gets the port" vpn.example.com:51821 "$(endpoint_format vpn.example.com 51821)"
eq "endpoint: explicit port kept" vpn.example.com:443 "$(endpoint_format vpn.example.com:443 51820)"
eq "endpoint: bare colon gets the port, as the page does" "host::51820" "$(endpoint_format host: 51820)"

# ---- Client config, byte for byte against buildConfig() --------------------------

eq "allowed: full" "0.0.0.0/0, ::/0" "$(client_allowed_ips 0 192.168.1.0/24 10.9.0.0/24)"
eq "allowed: home" "192.168.1.0/24, 10.9.0.0/24" "$(client_allowed_ips 1 192.168.1.0/24 10.9.0.0/24)"
eq "allowed: home without LAN" 10.9.0.0/24 "$(client_allowed_ips 1 "" 10.9.0.0/24)"
eq "allowed: full with extras" "0.0.0.0/0, ::/0, $HALVES" "$(client_allowed_ips 0 192.168.1.0/24 10.9.0.0/24 "$HALVES")"
eq "allowed: home with extras" "192.168.1.0/24, 10.9.0.0/24, $HALVES" "$(client_allowed_ips 1 192.168.1.0/24 10.9.0.0/24 "$HALVES")"
eq "allowed: empty extras add nothing" "0.0.0.0/0, ::/0" "$(client_allowed_ips 0 192.168.1.0/24 10.9.0.0/24 "")"

KEY_B=CJmRkCZvMV0wN6v5WFTyhkhwTx6v/gPjcZKyFT1BuXY=

# buildConfig() joins its lines with "\n" and ends with an empty element, so every
# line, the last included, ends in exactly one newline.
printf '%s\n' "[Interface]" "PrivateKey = $KEY_A" "Address = 10.9.0.2/32" "DNS = 192.168.1.1" "" \
	"[Peer]" "PublicKey = $KEY_B" "AllowedIPs = 0.0.0.0/0, ::/0" "Endpoint = 203.0.113.7:51820" \
	"PersistentKeepalive = 25" >"$TMP/full.expected"
client_config "$KEY_A" 10.9.0.2/32 192.168.1.1 "$KEY_B" "$(client_allowed_ips 0 192.168.1.0/24 10.9.0.0/24)" \
	"$(endpoint_format 203.0.113.7 51820)" >"$TMP/full.actual"
if cmp -s "$TMP/full.expected" "$TMP/full.actual"; then pass "config: full tunnel"; else flunk "config: full tunnel differs"; fi

printf '%s\n' "[Interface]" "PrivateKey = $KEY_A" "Address = 10.9.0.2/32" "DNS = 192.168.1.1" "" \
	"[Peer]" "PublicKey = $KEY_B" "AllowedIPs = 192.168.1.0/24, 10.9.0.0/24" "Endpoint = vpn.example.com:51820" \
	"PersistentKeepalive = 25" >"$TMP/home.expected"
client_config "$KEY_A" 10.9.0.2/32 192.168.1.1 "$KEY_B" "$(client_allowed_ips 1 192.168.1.0/24 10.9.0.0/24)" \
	"$(endpoint_format vpn.example.com 51820)" >"$TMP/home.actual"
if cmp -s "$TMP/home.expected" "$TMP/home.actual"; then pass "config: home only"; else flunk "config: home only differs"; fi

printf '%s\n' "[Interface]" "PrivateKey = $KEY_A" "Address = 10.9.0.2/32" "" \
	"[Peer]" "PublicKey = $KEY_B" "AllowedIPs = 0.0.0.0/0, ::/0" "Endpoint = 10.0.2.2:51820" \
	"PersistentKeepalive = 25" >"$TMP/nodns.expected"
client_config "$KEY_A" 10.9.0.2/32 "" "$KEY_B" "0.0.0.0/0, ::/0" 10.0.2.2:51820 >"$TMP/nodns.actual"
if cmp -s "$TMP/nodns.expected" "$TMP/nodns.actual"; then pass "config: no DNS line when empty"; else flunk "config: no DNS differs"; fi

printf '%s\n' "[Interface]" "PrivateKey = $KEY_A" "Address = 10.9.0.2/32" "DNS = 192.168.1.1" "" \
	"[Peer]" "PublicKey = $KEY_B" "PresharedKey = $KEY_A" "AllowedIPs = 0.0.0.0/0, ::/0" \
	"Endpoint = 10.0.2.2:51820" "PersistentKeepalive = 25" >"$TMP/psk.expected"
client_config "$KEY_A" 10.9.0.2/32 192.168.1.1 "$KEY_B" "0.0.0.0/0, ::/0" 10.0.2.2:51820 "$KEY_A" >"$TMP/psk.actual"
if cmp -s "$TMP/psk.expected" "$TMP/psk.actual"; then pass "config: preshared key after PublicKey"; else flunk "config: preshared key differs"; fi

printf '%s\n' "[Interface]" "PrivateKey = $KEY_A" "Address = 10.9.0.2/32" "DNS = 10.9.0.1" "" \
	"[Peer]" "PublicKey = $KEY_B" "AllowedIPs = 0.0.0.0/0, ::/0, 192.168.1.0/25, 192.168.1.128/25" \
	"Endpoint = 203.0.113.7:51820" "PersistentKeepalive = 25" >"$TMP/extras.expected"
client_config "$KEY_A" 10.9.0.2/32 10.9.0.1 "$KEY_B" "$(client_allowed_ips 0 192.168.1.0/24 10.9.0.0/24 "$HALVES")" \
	"$(endpoint_format 203.0.113.7 51820)" >"$TMP/extras.actual"
if cmp -s "$TMP/extras.expected" "$TMP/extras.actual"; then pass "config: extra addresses end AllowedIPs"; else flunk "config: extra addresses differ"; fi

# stored_extra_ips() against a stand-in for uci that holds $STORED.
# shellcheck disable=SC2329 # called by stored_extra_ips
uci() {
	[ "$*" = "-q get network.wg0.client_extra_ips" ] && printf '%s\n' "$STORED"
}
STORED=$HALVES
eq "stored extras: a clean value is used as it is" "$HALVES" "$(stored_extra_ips)"
for STORED in "192.168.1.10${NL}192.168.1.11" "192.168.1.10${TAB}192.168.1.11" 192.168.1.x '$(reboot)'; do
	eq "stored extras: [$STORED] counts as not set" "" "$(stored_extra_ips)"
done
STORED=
eq "stored extras: nothing stored" "" "$(stored_extra_ips)"
unset -f uci

# choose_endpoint() and ask_own_hostname() against a stand-in for uci that holds
# $STORED as client_endpoint.
# shellcheck disable=SC2329 # called by choose_endpoint and ask_own_hostname
uci() {
	[ "$*" = "-q get network.wg0.client_endpoint" ] && printf '%s\n' "$STORED"
}
EXISTING=1 DDNS_KIND=duckdns DDNS_HOST=myhome.duckdns.org WAN_CLASS=public
STORED=myhome.duckdns.org:51999
choose_endpoint
eq "endpoint: a port added to the DDNS name is kept" "myhome.duckdns.org:51999/myhome.duckdns.org:51999" "$ENDPOINT/$CLIENT_ENDPOINT"
for STORED in "" myhome.duckdns.org other.duckdns.org:51999 myhome.duckdns.org:99999 "myhome.duckdns.org:51999${NL}x" 203.0.113.7; do
	choose_endpoint
	eq "endpoint: the DDNS name replaces [$STORED]" "myhome.duckdns.org/myhome.duckdns.org" "$ENDPOINT/$CLIENT_ENDPOINT"
done
# Enter at the prompt takes the default it offers.
DDNS_PREV=hostname STORED=vpn.example.com:51999
eq "own hostname: the stored name is offered without its port" vpn.example.com \
	"$(printf '\n' | { ask_own_hostname >/dev/null && printf '%s\n' "$DDNS_HOST"; })"
STORED=vpn.example.com
eq "own hostname: the stored name is offered" vpn.example.com \
	"$(printf '\n' | { ask_own_hostname >/dev/null && printf '%s\n' "$DDNS_HOST"; })"
unset -f uci

# ---- DDNS answers -----------------------------------------------------------------
# Everything these accept ends up in /etc/config/ddns, and for Cloudflare inside
# single quotes in a string ddns-scripts passes to eval.

LONG254=$(printf '%0250d' 0 | tr 0 a).com
LONG64=$(printf '%064d' 0 | tr 0 a)
LONG65=$(printf '%065d' 0 | tr 0 a)
LONG101=$(printf '%0101d' 0 | tr 0 a)
HOSTILE_COMMON="' \" \$(reboot) \`reboot\` ; |"

for v in vpn.example.com a.b my-host.duckdns.org x1.example.co.uk 1.example.com "${LONG64%a}.com"; do
	accepts "hostname $v" valid_hostname "$v"
done
for v in example Vpn.example.com .a.b a.b. a..b -a.b a-.b a.-b "a b.c" "a'b.c" 'a"b.c' '$(reboot).com' \
	'`reboot`.com' "a;b.com" "a${NL}b.com" "é.com" "$LONG254" a.b:443 a_b.com "a.b " "*.example.com" \
	1.2.3.4 "$LONG64.com"; do
	rejects "hostname rejects [$v]" valid_hostname "$v"
done
rejects "hostname rejects empty" valid_hostname ""

for v in myhome my-home abc123 myhome.duckdns.org; do
	accepts "duckdns name $v" valid_duckdns_name "$v"
done
for v in -a a- My a.b a_b "a b" "a'b" '$(reboot)' '`x`' "a;b" "a${NL}b" "é" "$LONG64" .duckdns.org; do
	rejects "duckdns name rejects [$v]" valid_duckdns_name "$v"
done
rejects "duckdns name rejects empty" valid_duckdns_name ""

accepts "duckdns token uuid" valid_duckdns_token 0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0
accepts "duckdns token uppercase hex" valid_duckdns_token 0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0
for v in g123 "ab cd" "ab'" 'ab$(reboot)' 'ab`x`' "ab;" "ab${NL}cd" "é" "$LONG65"; do
	rejects "duckdns token rejects [$v]" valid_duckdns_token "$v"
done
rejects "duckdns token rejects empty" valid_duckdns_token ""

accepts "cloudflare token 40 chars" valid_cloudflare_token AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-Ab
for v in "ab'cd" 'ab"cd' "ab cd" 'ab$(reboot)' 'ab`x`' "ab;cd" "ab${NL}cd" "é" "$LONG101" a/b a+b a=b; do
	rejects "cloudflare token rejects [$v]" valid_cloudflare_token "$v"
done
rejects "cloudflare token rejects empty" valid_cloudflare_token ""
for v in $HOSTILE_COMMON; do
	rejects "cloudflare token rejects [x$v]" valid_cloudflare_token "x$v"
	rejects "duckdns token rejects [a$v]" valid_duckdns_token "a$v"
done

eq "zone default" example.com "$(default_zone vpn.example.com)"
eq "zone default, deeper name" example.co "$(default_zone a.b.example.co)"
eq "zone default of the apex" example.com "$(default_zone example.com)"
accepts "zone fits" zone_fits vpn.example.com example.com
accepts "zone fits the apex" zone_fits example.com example.com
accepts "zone fits a sub-zone" zone_fits a.b.example.com b.example.com
rejects "zone must end on a label" zone_fits vpn.example.com ample.com
rejects "zone longer than host" zone_fits vpn.example.com vpn.example.com.evil
rejects "zone with a quote" zone_fits vpn.example.com "example.com'"
rejects "zone without a dot" zone_fits vpn.example.com com
rejects "zone empty" zone_fits vpn.example.com ""

eq "cloudflare domain" vpn@example.com "$(cloudflare_domain vpn.example.com example.com)"
eq "cloudflare domain, apex" @example.com "$(cloudflare_domain example.com example.com)"
eq "cloudflare domain, two labels" a.b@example.com "$(cloudflare_domain a.b.example.com example.com)"
eq "cloudflare domain, sub-zone" a@b.example.com "$(cloudflare_domain a.b.example.com b.example.com)"

for v in 1 2 3; do
	accepts "choice3 $v" valid_choice3 "$v"
done
rejects "choice3 rejects 4" valid_choice3 4
rejects "choice3 rejects empty" valid_choice3 ""

eq "merge: keeps order, drops repeats" "a b c d" "$(merge_words "a b c" "b d a")"
eq "merge: package record" "luci-proto-wireguard wireguard-tools qrencode luci-app-ddns" \
	"$(merge_words "luci-proto-wireguard wireguard-tools qrencode" "wireguard-tools luci-app-ddns")"
eq "merge: empty" "" "$(merge_words "")"

eq "mask: every occurrence" "token=*** again ***" "$(printf '%s\n' "token=s3cr3t again s3cr3t" | mask_token s3cr3t)"
eq "mask: empty token changes nothing" "abc" "$(printf '%s\n' abc | mask_token "")"
eq "mask: token taken literally" "axb" "$(printf '%s\n' axb | mask_token a.b)"

printf '%s\n' "Update needed - L: '203.0.113.7' <> R: ''" \
	" 120001       : Update successful - IP '203.0.113.7' send" \
	" 120400       : Forced update successful - IP: '203.0.113.9' send" >"$TMP/ddns.log"
eq "updated IP: last success line" 203.0.113.9 "$(ddns_updated_ip "$TMP/ddns.log")"
printf '%s\n' " 120001       : Update successful - IP '198.51.100.4' send" >"$TMP/ddns1.log"
eq "updated IP: 24.10/25.12 plain form" 198.51.100.4 "$(ddns_updated_ip "$TMP/ddns1.log")"
printf '%s\n' "IP update not accepted by DDNS Provider" >"$TMP/ddns2.log"
eq "updated IP: none after a rejection" "" "$(ddns_updated_ip "$TMP/ddns2.log")"
eq "updated IP: missing log" "" "$(ddns_updated_ip "$TMP/missing.log")"

# ---- Pinned hash of the page script ------------------------------------------------

if command -v sha256sum >/dev/null 2>&1; then
	actual=$(sha256sum "$ROOT/wg-clients-install.sh" | awk '{ print $1 }')
else
	actual=$(shasum -a 256 "$ROOT/wg-clients-install.sh" | awk '{ print $1 }')
fi
eq "WGC_SHA256 matches wg-clients-install.sh" "$actual" "$WGC_SHA256"

printf '\n%d tests, %d failed\n' "$COUNT" "$FAILS"
[ "$FAILS" = 0 ]
