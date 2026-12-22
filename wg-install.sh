#!/bin/sh
# One-command WireGuard server for OpenWrt 24.10 and 25.12.
#
#   wget -O /tmp/wg.sh https://raw.githubusercontent.com/harshyadav-bd/wireview-openwrt/main/wg-install.sh && sh /tmp/wg.sh
#   sh /tmp/wg.sh rollback     restore the settings from before the first install
#   sh /tmp/wg.sh uninstall    remove only what this script added
#
# POSIX sh for BusyBox ash. The one extension used is "local" (ash and dash have it).
# shellcheck disable=SC3043

RAW_BASE=https://raw.githubusercontent.com/harshyadav-bd/wireview-openwrt/main
REPO_URL=https://github.com/harshyadav-bd/wireview-openwrt
# SHA-256 of wg-clients-install.sh; tests/unit.sh checks that it is current.
WGC_SHA256=3d5f2fb893fd3d4f3383e7f0738a0c4cc6b72ada25c0619c63073674444621c1
# Answers with the caller's IPv4 address as plain text.
PUBLIC_IP_URL=https://checkip.amazonaws.com/

STATE=/etc/config/wg_installer
BACKUP_DIR=/etc/wg-installer/backups
# sysupgrade keeps the files listed here. The list names itself too, or it would
# be gone after the first upgrade and the backups with the next one.
KEEP_FILE=/lib/upgrade/keep.d/wg-installer
LOG=/tmp/wg-install.log
# Dependents first, so packages can be removed one by one in this order.
PACKAGES="luci-proto-wireguard wireguard-tools qrencode"
DDNS_PACKAGES="luci-app-ddns"
CLOUDFLARE_PACKAGES="ddns-scripts-cloudflare luci-app-ddns"
# Files of the ddns-scripts updater for this installer's section.
DDNS_MARKER=/var/run/ddns/wgi_ddns.update
DDNS_LOG=/var/log/ddns/wgi_ddns.log
DDNS_WAIT=90
MIN_FREE_KB=2048
DEFAULT_PORT=51820
DEFAULT_SUBNET=10.9.0.0/24
DEFAULT_CLIENT=phone
# LAN ranges that routers ship with, so many other networks use them too.
COMMON_LANS="192.168.0.0/23 10.0.0.0/24"
# The files wg-clients-install.sh writes; its own "remove" deletes the same four.
PAGE_FILES="/www/luci-static/resources/view/wg-clients.js /usr/share/luci/menu.d/luci-app-wg-clients.json /usr/share/rpcd/acl.d/luci-app-wg-clients.json /lib/upgrade/keep.d/luci-app-wg-clients"

# ask: nothing changed yet. apply: a failure restores $BACKUP. finished: past that.
PHASE=ask

# ---- IPv4 arithmetic ---------------------------------------------------------
# All of it runs in awk, whose numbers are doubles: shell integers may not hold
# 32 unsigned bits on a 32-bit router. Plain POSIX awk, no gawk extensions.

IP4_AWK='
function parse(s, r,    a, o, n, i, ip, size) {
	n = split(s, a, "/")
	if (n < 1 || n > 2 || (n == 2 && (a[2] !~ /^(0|[1-9][0-9]?)$/ || a[2] + 0 > 32)))
		return 0
	if (split(a[1], o, ".") != 4)
		return 0
	ip = 0
	for (i = 1; i <= 4; i++) {
		if (o[i] !~ /^(0|[1-9][0-9]?[0-9]?)$/ || o[i] + 0 > 255)
			return 0
		ip = ip * 256 + o[i]
	}
	r["ip"] = ip
	r["bits"] = (n == 2) ? a[2] + 0 : 32
	size = 2 ^ (32 - r["bits"])
	r["start"] = int(ip / size) * size
	r["end"] = r["start"] + size - 1
	return 1
}

function dotted(n) {
	return int(n / 16777216) % 256 "." int(n / 65536) % 256 "." int(n / 256) % 256 "." n % 256
}

# End of the RFC 1918 block holding ip, or -1.
function blockend(ip,    b, i, n) {
	n = split("10.0.0.0/8 172.16.0.0/12 192.168.0.0/16", b, " ")
	for (i = 1; i <= n; i++)
		if (parse(b[i], C) && ip >= C["start"] && ip <= C["end"])
			return C["end"]
	return -1
}

function kind(ip) {
	if (blockend(ip) >= 0)
		return "private"
	if (parse("100.64.0.0/10", C) && ip >= C["start"] && ip <= C["end"])
		return "cgnat"
	return "public"
}

# Parse ARGV[first..] into US/UE/UB, skipping anything invalid.
function load_used(first,    i) {
	nused = 0
	for (i = first; i < ARGC; i++)
		if (parse(ARGV[i], B)) {
			nused++
			US[nused] = B["start"]; UE[nused] = B["end"]; UB[nused] = B["bits"]
		}
}

# First /24 from A onwards, within its private block, overlapping nothing used.
function free24(    s, e, i, hit) {
	load_used(3)
	s = int(A["start"] / 256) * 256
	e = blockend(s)
	if (e < 0)
		e = s + 255
	for (; s + 255 <= e; s += 256) {
		hit = 0
		for (i = 1; i <= nused; i++)
			if (s <= UE[i] && US[i] <= s + 255) { hit = 1; break }
		if (!hit) {
			print dotted(s) "/24"
			return 0
		}
	}
	return 1
}

# First host after the network address that is not the server (ARGV[3]) and not
# inside a used range narrower than the network: nextFreeIp() in the page.
function freehost(    n, i, hit) {
	if (!parse(ARGV[3], S))
		return 1
	load_used(4)
	for (n = A["start"] + 1; n < A["end"]; n++) {
		if (n == S["ip"])
			continue
		hit = 0
		for (i = 1; i <= nused; i++)
			if (UB[i] > A["bits"] && n >= US[i] && n <= UE[i]) { hit = 1; break }
		if (!hit) {
			print dotted(n)
			return 0
		}
	}
	return 1
}

BEGIN {
	op = ARGV[1]
	if (!parse(ARGV[2], A))
		exit 1
	if (op == "valid")
		exit 0
	if (op == "net") {
		print dotted(A["start"]) "/" A["bits"]
		exit 0
	}
	if (op == "range") {
		print dotted(A["start"]) " " dotted(A["end"])
		exit 0
	}
	if (op == "host") {
		print dotted(A["start"] + ARGV[3])
		exit 0
	}
	if (op == "halves") {
		if (A["bits"] == 32)
			exit 1
		bits = A["bits"] + 1
		print dotted(A["start"]) "/" bits ", " dotted(A["start"] + 2 ^ (32 - bits)) "/" bits
		exit 0
	}
	if (op == "class") {
		print kind(A["ip"])
		exit 0
	}
	if (op == "overlap") {
		load_used(3)
		for (i = 1; i <= nused; i++)
			if (A["start"] <= UE[i] && US[i] <= A["end"])
				exit 0
		exit 1
	}
	if (op == "next24")
		exit free24()
	if (op == "nextfree")
		exit freehost()
	exit 2
}'

# ip4 OP ADDR [ARG...]
#   valid ADDR                 exit 0 if ADDR is a.b.c.d or a.b.c.d/n
#   net CIDR                   network/prefix
#   range CIDR                 first and last address (network and broadcast)
#   host CIDR N                the Nth address of the network
#   halves CIDR                the network's two halves joined by ", "; exit 1 for a /32
#   class IP                   private, cgnat or public
#   overlap CIDR USED...       exit 0 if CIDR overlaps any USED
#   next24 CIDR USED...        first free /24 from CIDR on, within its private block
#   nextfree NET SERVER USED...  first free client address (as the page picks it)
ip4() {
	local op="$1" a
	shift
	# Only digits, dots and slashes reach awk, so no argument can look like an option.
	for a; do
		case $a in *[!0-9./]*) return 2 ;; esac
	done
	awk "$IP4_AWK" "$op" "$@"
}

# CIDR: true when it shares addresses with one of COMMON_LANS.
lan_is_common() {
	# shellcheck disable=SC2086 # COMMON_LANS is a list
	ip4 overlap "$1" $COMMON_LANS
}

# ---- Input validators (pure) -------------------------------------------------

valid_port() {
	case $1 in '' | 0* | *[!0-9]*) return 1 ;; esac
	[ ${#1} -le 5 ] && [ "$1" -le 65535 ]
}

# A private IPv4 network, /16 to /30.
valid_subnet() {
	case $1 in */*) ;; *) return 1 ;; esac
	ip4 valid "$1" || return 1
	[ "${1#*/}" -ge 16 ] && [ "${1#*/}" -le 30 ] && [ "$(ip4 class "${1%/*}")" = private ]
}

# 1 to 40 of letters, digits, space, - and _, not starting or ending in a space.
valid_name() {
	case $1 in '' | ' '* | *' ' | *[!A-Za-z0-9\ _-]*) return 1 ;; esac
	[ ${#1} -le 40 ]
}

valid_mode() {
	case $1 in full | home) return 0 ;; esac
	return 1
}

valid_choice() {
	case $1 in 1 | 2 | 3 | 4) return 0 ;; esac
	return 1
}

# Hostname or IPv4 address, optionally followed by :port.
valid_endpoint() {
	local host="$1"
	case $1 in *:*)
		host=${1%:*}
		valid_port "${1##*:}" || return 1
		;;
	esac
	case $host in '' | [.-]* | *[.-] | *..* | *[!A-Za-z0-9.-]*) return 1 ;; esac
	[ ${#host} -le 253 ] || return 1
	case $host in *[!0-9.]*) return 0 ;; esac
	ip4 valid "$host"
}

valid_key() {
	case $1 in *[!A-Za-z0-9+/=]* | *[!=]) return 1 ;; esac
	[ ${#1} -eq 44 ]
}

valid_choice3() {
	case $1 in 1 | 2 | 3) return 0 ;; esac
	return 1
}

# ---- DDNS answers (pure) -----------------------------------------------------
# The Cloudflare updater puts the token, hostname and zone inside single quotes
# in a string it passes to eval, so these allow-lists are what keeps quotes and
# shell syntax out of it.

# Lowercase DNS name with at least one dot, labels of at most 63 characters and
# a last label that is not all digits (so an IPv4 address is not a hostname).
valid_hostname() {
	case $1 in *.*) ;; *) return 1 ;; esac
	case $1 in [.-]* | *[.-] | *..* | *.-* | *-.* | *[!a-z0-9.-]*) return 1 ;; esac
	case ${1##*.} in *[!0-9]*) ;; *) return 1 ;; esac
	[ ${#1} -le 253 ] && printf '%s\n' "$1" | awk -F. '{ for (i = 1; i <= NF; i++) if (length($i) > 63) exit 1 }'
}

# The part before .duckdns.org; the full name is accepted too.
valid_duckdns_name() {
	local name="${1%.duckdns.org}"
	case $name in '' | -* | *- | *[!a-z0-9-]*) return 1 ;; esac
	[ ${#name} -le 63 ]
}

# DuckDNS tokens are hex with hyphens (a UUID).
valid_duckdns_token() {
	case $1 in '' | *[!0-9a-fA-F-]*) return 1 ;; esac
	[ ${#1} -le 64 ]
}

valid_cloudflare_token() {
	case $1 in '' | *[!A-Za-z0-9_-]*) return 1 ;; esac
	[ ${#1} -le 100 ]
}

# Default zone for a hostname: its last two labels.
default_zone() {
	printf '%s\n' "$1" | awk -F. 'NF >= 2 { print $(NF - 1) "." $NF }'
}

# hostname zone: the zone must be a valid name that the hostname ends with.
zone_fits() {
	valid_hostname "$2" || return 1
	case $1 in "$2" | *".$2") return 0 ;; esac
	return 1
}

# hostname zone -> the Cloudflare "domain" option, always in host@zone form:
# "@zone" for the zone apex (24.10 and 25.12 both read an empty host as the apex;
# 25.12 would turn "zone@zone" into zone.zone).
cloudflare_domain() {
	if [ "$1" = "$2" ]; then
		printf '@%s\n' "$2"
	else
		printf '%s@%s\n' "${1%."$2"}" "$2"
	fi
}

# Words of all arguments, each once, in first-seen order.
merge_words() {
	local w out=""
	# shellcheck disable=SC2048 # split on purpose
	for w in $*; do
		case " $out " in *" $w "*) ;; *) out="${out:+$out }$w" ;; esac
	done
	printf '%s\n' "$out"
}

# token: copies stdin to stdout with every occurrence of token replaced by ***.
mask_token() {
	TOKEN=$1 awk '{
		t = ENVIRON["TOKEN"]
		if (t != "")
			while ((i = index($0, t)) > 0)
				$0 = substr($0, 1, i - 1) "***" substr($0, i + length(t))
		print
	}'
}

# log file: the IP of the last update ddns-scripts reported as successful.
# 25.12 and 24.10 write "Update successful - IP 'x' send" or
# "Forced update successful - IP: 'x' send".
ddns_updated_ip() {
	sed -n -e "s/.*successful - IP '\([0-9.]*\)' send.*/\1/p" \
		-e "s/.*successful - IP: '\([0-9.]*\)' send.*/\1/p" "$1" 2>/dev/null | tail -n 1
}

# ---- Client config (pure) ----------------------------------------------------

# address port: append the port unless the address already ends in :digits,
# as buildConfig() in the page does.
endpoint_format() {
	case $1 in *:*)
		case ${1##*:} in '' | *[!0-9]*) ;; *)
			printf '%s\n' "$1"
			return
			;;
		esac
		;;
	esac
	printf '%s:%s\n' "$1" "$2"
}

# home_only lan_net vpn_net extras: the page's AllowedIPs, its homeNets without
# empties, followed by the extra addresses when there are any.
client_allowed_ips() {
	local ips
	if [ "$1" != 1 ]; then
		ips='0.0.0.0/0, ::/0'
	elif [ -n "$2" ]; then
		ips="$2, $3"
	else
		ips=$3
	fi
	printf '%s\n' "$ips${4:+, $4}"
}

# private_key address dns server_public_key allowed_ips endpoint [preshared_key]
# Line for line what buildConfig() in wg-clients-install.sh produces, including
# the final newline, so the terminal QR and the page's QR carry the same text.
client_config() {
	printf '[Interface]\nPrivateKey = %s\nAddress = %s\n' "$1" "$2"
	[ -z "$3" ] || printf 'DNS = %s\n' "$3"
	printf '\n[Peer]\nPublicKey = %s\n' "$4"
	[ -z "${7:-}" ] || printf 'PresharedKey = %s\n' "$7"
	printf 'AllowedIPs = %s\nEndpoint = %s\nPersistentKeepalive = 25\n' "$5" "$6"
}

# ---- Output, prompts, failure ------------------------------------------------

# Everything said is mirrored to the log, in case the session drops mid-apply.
# Private keys never pass through here.
say() {
	printf '%s\n' "$*"
	printf '%s\n' "$*" >>"$LOG" 2>/dev/null
}

run_logged() {
	"$@" >>"$LOG" 2>&1
}

fail() {
	say "Error: $*"
	case $PHASE in
	ask)
		say "Nothing was changed."
		;;
	apply)
		PHASE=finished
		# A second Ctrl-C must not cut the restore short.
		trap '' INT TERM
		if restore_backup "$BACKUP" && reload_services; then
			say "Your previous settings were restored from $BACKUP."
		else
			say "Restoring failed. Restore by hand with: tar -xzf $BACKUP -C / && reboot"
		fi
		say "Details: $LOG"
		;;
	esac
	exit 1
}

unchanged() {
	say "Nothing was changed."
	exit 0
}

# prompt default: one line ending in ": ", answer in ANSWER. Enter takes the
# default; end of input stops the script.
ask() {
	if [ -n "$2" ]; then
		printf '%s [%s]: ' "$1" "$2"
	else
		printf '%s: ' "$1"
	fi
	if ! read -r ANSWER; then
		printf '\n'
		fail "No answer (end of input)."
	fi
	[ -n "$ANSWER" ] || ANSWER=$2
}

# prompt default validator message
ask_valid() {
	while :; do
		ask "$1" "$2"
		"$3" "$ANSWER" && return 0
		say "$4"
	done
}

# prompt Y|N: exit status 0 for yes.
confirm() {
	local hint=y/N
	[ "$2" = Y ] && hint=Y/n
	while :; do
		ask "$1 [$hint]" ""
		case ${ANSWER:-$2} in
		[Yy] | [Yy][Ee][Ss]) return 0 ;;
		[Nn] | [Nn][Oo]) return 1 ;;
		esac
		say "Please answer y or n."
	done
}

# ---- UCI helpers ---------------------------------------------------------------

# A uci command that must succeed. The message names the key, never the value,
# which may be a private key.
u() {
	uci -q "$@" || fail "Could not change the setting ${2%%=*}."
}

ensure_section() { # config name type
	uci -q get "$1.$2" >/dev/null || u set "$1.$2=$3"
}

# Writes only when the value differs, so a second run leaves files byte-identical.
uci_set() { # config.section.option value
	[ "$(uci -q get "$1")" = "$2" ] || u set "$1=$2"
}

uci_list() { # config.section.option value...
	local key="$1" v
	shift
	[ "$(uci -q get "$key")" = "$*" ] && return 0
	uci -q delete "$key"
	for v; do
		u add_list "$key=$v"
	done
}

# Section ids of an interface's clients.
peer_sections() {
	uci -q -X show network | sed -n "s/^network\.\([^.=]*\)=wireguard_$1\$/\1/p"
}

# LuCI keeps unsaved changes per session under /var/run/rpcd; the CLI uses /tmp/.uci.
has_pending_changes() {
	local f
	[ -n "$(uci changes 2>/dev/null)" ] && return 0
	for f in /var/run/rpcd/uci-*/*; do
		[ -s "$f" ] && return 0
	done
	return 1
}

# ---- Backups -------------------------------------------------------------------

make_backup() {
	local f
	mkdir -p "$BACKUP_DIR" "${KEEP_FILE%/*}" && chmod 700 "${BACKUP_DIR%/*}" "$BACKUP_DIR" || return 1
	printf '%s\n' "${BACKUP_DIR%/*}" "$KEEP_FILE" >"$KEEP_FILE" || return 1
	f="$BACKUP_DIR/config-$(date +%Y%m%d-%H%M%S).tar.gz"
	if ! (umask 077 && tar -czf "$f" -C / etc/config) >>"$LOG" 2>&1; then
		rm -f "$f"
		return 1
	fi
	chmod 600 "$f"
	BACKUP=$f
	prune_backups
}

# Keep the newest 5, plus the snapshot from before the first install (rollback needs it).
prune_backups() {
	local keep n f
	keep=$(uci -q get wg_installer.main.backup)
	set -- "$BACKUP_DIR"/config-*.tar.gz
	n=$#
	for f; do
		[ "$n" -le 5 ] && break
		[ "$f" = "$keep" ] || rm -f "$f"
		n=$((n - 1))
	done
}

# Puts back every file the archive holds. Of the files it lacks, only this
# installer's own work goes: its state file, and its wgi_ddns section inside a
# ddns config that a package installed since. Files of other packages installed
# since stay. Unpacks to /tmp first so a bad archive changes nothing. Only changed
# files are written, each through a temporary file and mv, so a full overlay or a
# power cut cannot leave a config file truncated.
restore_backup() {
	local dir f n rc=0
	dir=$(mktemp -d /tmp/wg-restore.XXXXXX) || return 1
	if ! tar -xzf "$1" -C "$dir" >>"$LOG" 2>&1 || [ ! -s "$dir/etc/config/network" ]; then
		rm -rf "$dir"
		return 1
	fi
	# On 24.10 "ddns stop" only stops sections still in the config, so stop first.
	ddns_service stop
	for f in /tmp/.uci/*; do
		[ -e "$f" ] && uci -q revert "${f##*/}"
	done
	for f in "$dir"/etc/config/*; do
		n=${f##*/}
		cmp -s "$f" "/etc/config/$n" && continue
		if ! { cp -p "$f" "/etc/config/.$n.wgi" && mv "/etc/config/.$n.wgi" "/etc/config/$n"; }; then
			rm -f "/etc/config/.$n.wgi"
			rc=1
		fi
	done
	[ -e "$dir$STATE" ] || rm -f "$STATE" || rc=1
	if [ ! -e "$dir/etc/config/ddns" ] && uci -q get ddns.wgi_ddns >/dev/null; then
		uci -q delete ddns.wgi_ddns && uci -q commit ddns || rc=1
	fi
	rm -rf "$dir"
	return $rc
}

# Returns the firewall's status; ddns is started again only if it is enabled.
reload_services() {
	local rc
	run_logged /etc/init.d/network reload
	run_logged /etc/init.d/firewall reload
	rc=$?
	ddns_service start
	stop_stray_updater
	return $rc
}

# stop | start the ddns service if it is installed; start only when enabled.
ddns_service() {
	[ -x /etc/init.d/ddns ] || return 0
	[ "$1" = stop ] || /etc/init.d/ddns enabled || return 0
	run_logged /etc/init.d/ddns "$1"
	return 0
}

# On 24.10 "ddns stop" sees only the sections in the config. A late hotplug event
# from an earlier network restart can start the wgi_ddns updater just before the
# section is deleted; that updater would run on, so it is stopped here.
stop_stray_updater() {
	local pid
	uci -q get ddns.wgi_ddns >/dev/null && return 0
	pid=$(cat /var/run/ddns/wgi_ddns.pid 2>/dev/null) || return 0
	case $pid in '' | *[!0-9]*) return 0 ;; esac
	grep -q wgi_ddns "/proc/$pid/cmdline" 2>/dev/null && kill "$pid" 2>/dev/null
	return 0
}

uci_unset() { # config.section.option
	uci -q get "$1" >/dev/null || return 0
	u delete "$1"
}

# ---- Looking at the router (phase 1, changes nothing) ----------------------------

preflight() {
	if [ ! -t 0 ]; then
		say "This script asks questions, so it cannot be piped into sh. Run:"
		say "  wget -O /tmp/wg.sh $RAW_BASE/wg-install.sh && sh /tmp/wg.sh"
		exit 1
	fi
	[ "$(id -u)" = 0 ] || fail "Run this as root."
	[ -f /etc/openwrt_release ] || fail "This does not look like OpenWrt (no /etc/openwrt_release)."
	if command -v apk >/dev/null 2>&1; then
		PKG=apk
	elif command -v opkg >/dev/null 2>&1; then
		PKG=opkg
	else
		fail "Neither apk nor opkg was found."
	fi
	has_pending_changes && fail "There are unsaved settings changes. Apply or revert them in LuCI (top right), or see them with 'uci changes', then run this again."
}

# The running release, such as 24.10.8.
openwrt_release() {
	sed -n "s/^DISTRIB_RELEASE='\(.*\)'\$/\1/p" /etc/openwrt_release
}

check_release() {
	local release
	release=$(openwrt_release)
	case $release in
	24.10.* | 25.12.*) ;;
	*)
		say "This installer is made for OpenWrt 24.10 and 25.12; this router runs ${release:-an unknown release}."
		confirm "Continue anyway?" N || unchanged
		;;
	esac
}

pkg_installed() {
	if [ "$PKG" = apk ]; then
		apk info -e "$1" >/dev/null 2>&1
	else
		opkg list-installed 2>/dev/null | awk -v p="$1" '$1 == p { found = 1 } END { exit !found }'
	fi
}

# Runs after the DDNS question, because the provider decides what is needed.
check_packages() {
	local p wanted="$PACKAGES" dir=/ kb
	case $DDNS_KIND in
	duckdns) wanted="$wanted $DDNS_PACKAGES" ;;
	cloudflare) wanted="$wanted $CLOUDFLARE_PACKAGES" ;;
	esac
	MISSING=
	for p in $(merge_words "$wanted"); do
		pkg_installed "$p" || MISSING="${MISSING:+$MISSING }$p"
	done
	[ -n "$MISSING" ] || return 0
	[ -d /overlay ] && dir=/overlay
	kb=$(df -k "$dir" 2>/dev/null | awk 'END { print $(NF - 2) }')
	case $kb in '' | *[!0-9]*) return 0 ;; esac
	[ "$kb" -ge "$MIN_FREE_KB" ] || fail "Only $kb KB free in $dir; the packages need about $MIN_FREE_KB KB."
}

# Sets INSTALLED (our interface per the state file, or empty), IF (the name to
# use), EXISTING (1 if IF already exists as our WireGuard interface) and FOREIGN
# (WireGuard interfaces this script did not create; never modified).
detect_interfaces() {
	local f n=0
	INSTALLED=$(uci -q get wg_installer.main.iface)
	IF=$INSTALLED
	EXISTING=0
	FOREIGN=
	for f in $(uci -q -X show network | sed -n "s/^network\.\([^.=]*\)\.proto='wireguard'\$/\1/p"); do
		if [ "$f" = "$IF" ]; then
			EXISTING=1
		else
			FOREIGN="${FOREIGN:+$FOREIGN }$f"
		fi
	done
	[ "$EXISTING" = 1 ] && return
	if [ -n "$IF" ] && ! uci -q get "network.$IF" >/dev/null; then
		return
	fi
	while uci -q get "network.wg$n" >/dev/null || [ -e "/sys/class/net/wg$n" ]; do
		n=$((n + 1))
	done
	IF=wg$n
}

# Name of the firewall zone that holds a network.
zone_for_network() {
	local sid
	for sid in $(uci -q -X show firewall | sed -n 's/^firewall\.\([^.=]*\)=zone$/\1/p'); do
		case " $(uci -q get "firewall.$sid.network") " in *" $1 "*)
			uci -q get "firewall.$sid.name"
			return
			;;
		esac
	done
	return 1
}

zone_name_taken() {
	uci -q -X show firewall | grep -v '^firewall\.wgi_zone\.' | grep -qx "firewall\.[^.]*\.name='$1'"
}

detect_network() {
	WAN_IF='' WAN_IP='' LAN_IP='' LAN_SUB=''
	# shellcheck source=/dev/null
	. /lib/functions/network.sh
	network_flush_cache
	# "wan" when it exists: the default route may belong to a foreign VPN client.
	if uci -q get network.wan >/dev/null; then
		WAN_IF=wan
	else
		network_find_wan WAN_IF || WAN_IF=wan
	fi
	network_get_ipaddr WAN_IP "$WAN_IF"
	network_get_ipaddr LAN_IP lan
	network_get_subnet LAN_SUB lan
	if [ -n "$WAN_IP" ]; then
		WAN_CLASS=$(ip4 class "$WAN_IP")
	else
		WAN_CLASS=none
	fi
	LAN_ZONE=$(zone_for_network lan) || fail "No firewall zone contains the lan network."
	WAN_ZONE=$(zone_for_network "$WAN_IF") || fail "No firewall zone contains the $WAN_IF network."
	ZONE=$(uci -q get firewall.wgi_zone.name)
	if [ -z "$ZONE" ]; then
		ZONE=vpn
		zone_name_taken vpn && ZONE=wgvpn
		zone_name_taken wgvpn &&
			fail "Firewall zones named vpn and wgvpn already exist. Rename one of them, then run this again."
	fi
}

# Every UDP port with a socket bound, IPv4 and IPv6 (port is hex after the last colon).
udp_ports() {
	cat /proc/net/udp /proc/net/udp6 2>/dev/null | awk '
		function hex(s,    i, n) {
			n = 0
			for (i = 1; i <= length(s); i++)
				n = n * 16 + index("0123456789ABCDEF", toupper(substr(s, i, 1))) - 1
			return n
		}
		$2 ~ /:/ { n = split($2, a, ":"); print hex(a[n]) }'
}

# Ports of foreign interfaces and of listeners, except our own interface's port.
used_ports() {
	local f own=""
	[ "$EXISTING" = 1 ] && own=$(uci -q get "network.$IF.listen_port")
	{
		for f in $FOREIGN; do
			uci -q get "network.$f.listen_port"
		done
		udp_ports
	} | awk -v own="$own" '$1 != own' | sort -un | tr '\n' ' '
}

# Every IPv4 range in use here: local addresses, routes, foreign WireGuard addresses.
# Routes shorter than /8 (default-like, such as OpenVPN's 0.0.0.0/1 + 128.0.0.0/1)
# are skipped: a connected subnet wins over them, and they would block every subnet.
used_networks() {
	local f a
	{
		ip -4 addr show 2>/dev/null | awk '$1 == "inet" { print $2 }'
		ip -4 route show table all 2>/dev/null || ip -4 route show
		for f in $FOREIGN; do
			for a in $(uci -q get "network.$f.addresses"); do
				echo "$a"
			done
		done
	} | awk '$1 != "default" {
		for (i = 1; i <= NF; i++)
			if ($i ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?$/) {
				n = split($i, p, "/")
				if (n == 1 || p[2] + 0 >= 8)
					print $i
				break
			}
	}' | sort -u | tr '\n' ' '
}

port_ok() {
	valid_port "$1" || return 1
	case " $USED_PORTS " in *" $1 "*) return 1 ;; esac
}

subnet_ok() {
	# shellcheck disable=SC2086 # USED_NETS is a list
	valid_subnet "$1" && ! ip4 overlap "$1" $USED_NETS
}

# An interface's first IPv4 address with a subnet, as the page's serverSubnet().
server_cidr() {
	local a
	for a in $(uci -q get "network.$1.addresses"); do
		case $a in */*) ;; *) continue ;; esac
		ip4 valid "$a" && [ "${a#*/}" -lt 31 ] && echo "$a" && return 0
	done
	return 1
}

# The stored client_extra_ips, as the page reads it: a value holding anything
# but digits, dots, slashes, commas and spaces counts as not set, so a
# hand-edited one cannot add lines to a profile.
stored_extra_ips() {
	local v
	v=$(uci -q get "network.$IF.client_extra_ips")
	case $v in *[!0-9./,\ ]*) v= ;; esac
	printf '%s\n' "$v"
}

# ---- Questions (phase 1) -------------------------------------------------------

ask_port() {
	local def
	USED_PORTS=$(used_ports)
	OLD_PORT=
	[ "$EXISTING" = 1 ] && OLD_PORT=$(uci -q get "network.$IF.listen_port")
	def=$OLD_PORT
	if ! port_ok "$def"; then
		def=$DEFAULT_PORT
		while ! port_ok "$def" && [ "$def" -lt 65535 ]; do
			def=$((def + 1))
		done
	fi
	ask_valid "WireGuard UDP port" "$def" port_ok "Enter a port from 1 to 65535 that nothing else on the router uses."
	PORT=$ANSWER
}

ask_subnet() {
	local def start
	if [ "$EXISTING" = 1 ]; then
		SERVER_CIDR=$(server_cidr "$IF") || fail "$IF has no IPv4 address with a subnet. Uninstall and install again."
		SUBNET=$(ip4 net "$SERVER_CIDR")
		say "VPN subnet: $SUBNET (kept, because existing clients use it)"
		return
	fi
	USED_NETS=$(used_networks)
	# Search on from the default; if all of 10/8 is taken, try the other private blocks.
	for start in "$DEFAULT_SUBNET" 172.16.0.0/24 192.168.0.0/24; do
		# shellcheck disable=SC2086 # USED_NETS is a list
		def=$(ip4 next24 "$start" $USED_NETS) && break
	done
	[ "$def" = "$DEFAULT_SUBNET" ] || say "$DEFAULT_SUBNET is already used on this router."
	ask_valid "VPN subnet" "$def" subnet_ok \
		"Enter a private network from /16 to /30, such as 10.9.0.0/24, that no address or route here uses."
	SUBNET=$(ip4 net "$ANSWER")
	SERVER_CIDR="$(ip4 host "$SUBNET" 1)/${SUBNET#*/}"
}

ask_mode() {
	local def=full
	[ "$EXISTING" = 1 ] && [ "$(uci -q get "network.$IF.client_home_only")" = 1 ] && def=home
	ask_valid "Send all traffic through the VPN (full) or only home network traffic (home)" "$def" valid_mode "Type full or home."
	HOME_ONLY=0
	[ "$ANSWER" = home ] && HOME_ONLY=1
}

# On a network that uses the same range as the home LAN, that network's own
# route beats the VPN's, so home devices do not answer. Listing the LAN as its
# two halves, each more specific than that route, keeps it reachable.
# Sets LAN_HALVES (those halves; empty unless the LAN is on a common range),
# OLD_EXTRA_IPS (client_extra_ips as stored) and EXTRA_IPS (as it will be stored;
# empty removes it).
ask_lan_clash() {
	local net def=Y
	LAN_HALVES=
	if lan_is_common "$LAN_SUB"; then
		net=$(ip4 net "$LAN_SUB")
		LAN_HALVES=$(ip4 halves "$net")
	fi
	OLD_EXTRA_IPS=$(stored_extra_ips)
	# Anything but the halves was chosen in the page.
	if [ -n "$OLD_EXTRA_IPS" ] && [ "$OLD_EXTRA_IPS" != "$LAN_HALVES" ]; then
		EXTRA_IPS=$OLD_EXTRA_IPS
		say "Client profiles also list $OLD_EXTRA_IPS (set under Client settings in LuCI; kept)."
		return
	fi
	EXTRA_IPS=
	[ -n "$LAN_HALVES" ] || return 0
	# On a later run the default is what is stored now.
	[ "$EXISTING" = 1 ] && [ -z "$OLD_EXTRA_IPS" ] && def=N
	say "Your home network $net uses a range many other networks use too."
	say "From such a network a VPN client reaches the internet but not your home devices."
	say "Listing your home network in client profiles as $LAN_HALVES keeps it reachable."
	say "While the VPN is on, that network's own devices in this range are then out of reach."
	say "Details: $REPO_URL#networks-on-the-same-range-as-your-home"
	if confirm "Add your home network to every client profile?" "$def"; then
		EXTRA_IPS=$LAN_HALVES
	fi
}

# Sets CLIENT_SID (empty for a new client) and CLIENT_ADDR. Returns 1 when a
# client of that name exists but its private key is not stored, so no QR is possible.
find_client() {
	local sid a used=""
	CLIENT_SID=
	CLIENT_PSK=
	for sid in $(peer_sections "$IF"); do
		for a in $(uci -q get "network.$sid.allowed_ips"); do
			case $a in *[!0-9./]*) ;; *) used="$used $a" ;; esac
		done
		[ -z "$CLIENT_SID" ] && [ "$(uci -q get "network.$sid.description")" = "$CLIENT_NAME" ] && CLIENT_SID=$sid
	done
	if [ -n "$CLIENT_SID" ]; then
		[ -n "$(uci -q get "network.$CLIENT_SID.private_key")" ] || return 1
		CLIENT_ADDR=$(uci -q get "network.$CLIENT_SID.allowed_ips" | sed 's/ /, /g')
		CLIENT_PSK=$(uci -q get "network.$CLIENT_SID.preshared_key")
		return 0
	fi
	# shellcheck disable=SC2086 # used is a list
	a=$(ip4 nextfree "$SUBNET" "${SERVER_CIDR%/*}" $used) || fail "No free address left in $SUBNET."
	CLIENT_ADDR=$a/32
}

ask_client() {
	local def="$DEFAULT_CLIENT" sid name
	# On a second run, default to the first client this script can show a QR for,
	# so Enter keeps it instead of adding a client.
	for sid in $(peer_sections "$IF"); do
		name=$(uci -q get "network.$sid.description")
		if valid_name "$name" && [ -n "$(uci -q get "network.$sid.private_key")" ]; then
			def=$name
			break
		fi
	done
	while :; do
		ask_valid "First client name" "$def" valid_name "Use 1 to 40 letters, digits, spaces, - or _."
		CLIENT_NAME=$ANSWER
		find_client && return
		say "A client named \"$CLIENT_NAME\" exists, but its private key is not stored on the router. Choose another name."
	done
}

# The value already stored is accepted unchanged: the page allows forms, such as
# [IPv6]:port, that this script does not offer.
endpoint_ok() {
	{ [ -n "$1" ] && [ "$1" = "$STORED_ENDPOINT" ]; } || valid_endpoint "$1"
}

# The first enabled DDNS service with a lookup_host, as the page's clientDefaults()
# picks it; this installer's own section is not counted (it also sets client_endpoint).
existing_ddns_host() {
	local sid host
	for sid in $(uci -q -X show ddns | sed -n 's/^ddns\.\([^.=]*\)=service$/\1/p'); do
		[ "$sid" != wgi_ddns ] && [ "$(uci -q get "ddns.$sid.enabled")" = 1 ] || continue
		host=$(uci -q get "ddns.$sid.lookup_host")
		[ -n "$host" ] && printf '%s\n' "$host" && return 0
	done
	return 1
}

lookup_public_ip() {
	local ip
	ip=$(wget -q -T 10 -O - "$PUBLIC_IP_URL" 2>/dev/null) || return 1
	case $ip in '' | *[!0-9.]*) return 1 ;; esac
	ip4 valid "$ip" && printf '%s\n' "$ip"
}

# Sets DDNS_KIND (duckdns, cloudflare, hostname, or empty for none), DDNS_HOST
# (the name clients use), DDNS_DOMAIN (the updater's domain option) and DDNS_TOKEN
# (empty means keep the stored one). DDNS_PREV is the choice of the last run.
ask_ddns() {
	local def=4
	DDNS_PREV=$(uci -q get wg_installer.main.ddns)
	DDNS_KIND='' DDNS_HOST='' DDNS_DOMAIN='' DDNS_TOKEN=''
	case $DDNS_PREV in
	duckdns) def=1 ;;
	cloudflare) def=2 ;;
	hostname) def=3 ;;
	esac
	say "A DDNS name keeps clients connecting when your public IP address changes:"
	say "  1) DuckDNS, free (recommended): https://www.duckdns.org"
	say "  2) Cloudflare, with your own domain: $REPO_URL#cloudflare-prerequisites"
	say "  3) I already have a hostname"
	say "  4) Skip"
	ask_valid "DDNS: choose 1, 2, 3 or 4" "$def" valid_choice "Type 1, 2, 3 or 4."
	case $ANSWER in
	1) ask_duckdns ;;
	2) ask_cloudflare ;;
	3) ask_own_hostname ;;
	esac
}

# kind option: the stored wgi_ddns value, only when the same provider is chosen again.
stored_ddns() {
	[ "$DDNS_PREV" = "$1" ] && uci -q get "ddns.wgi_ddns.$2"
}

# label validator message: sets DDNS_TOKEN. When the same provider is chosen
# again, Enter keeps the stored token, which is never shown.
ask_token() {
	TOKEN_CHECK=$2
	if [ -n "$(stored_ddns "$DDNS_KIND" password)" ]; then
		ask_valid "$1 token (Enter keeps the current one)" "" token_or_keep "$3"
	else
		ask_valid "$1 token" "" "$2" "$3"
	fi
	DDNS_TOKEN=$ANSWER
}

token_or_keep() {
	[ -z "$1" ] || "$TOKEN_CHECK" "$1"
}

ask_duckdns() {
	DDNS_KIND=duckdns
	say "On https://www.duckdns.org sign in, add a subdomain, and copy the token shown there."
	ask_valid "DuckDNS subdomain (the part before .duckdns.org)" "$(stored_ddns duckdns domain)" \
		valid_duckdns_name "Use lowercase letters, digits and -, such as myhome."
	DDNS_DOMAIN=${ANSWER%.duckdns.org}
	DDNS_HOST=$DDNS_DOMAIN.duckdns.org
	ask_token DuckDNS valid_duckdns_token "Paste the token from duckdns.org: hex digits and -."
}

ask_cloudflare() {
	local def
	DDNS_KIND=cloudflare
	say "Cloudflare needs an A record that already exists, set to DNS only, and an API token: $REPO_URL#cloudflare-prerequisites"
	ask_valid "Cloudflare hostname, such as vpn.example.com" "$(stored_ddns cloudflare lookup_host)" \
		valid_hostname "Enter a lowercase hostname such as vpn.example.com."
	DDNS_HOST=$ANSWER
	def=$(stored_ddns cloudflare domain)
	def=${def#*@}
	zone_fits "$DDNS_HOST" "$def" || def=$(default_zone "$DDNS_HOST")
	ask_valid "Cloudflare zone" "$def" cloudflare_zone_ok "Enter the domain $DDNS_HOST belongs to, such as example.com."
	DDNS_DOMAIN=$(cloudflare_domain "$DDNS_HOST" "$ANSWER")
	ask_token "Cloudflare API" valid_cloudflare_token "Paste the API token: letters, digits, - and _."
}

cloudflare_zone_ok() {
	zone_fits "$DDNS_HOST" "$1"
}

ask_own_hostname() {
	local def=""
	DDNS_KIND=hostname
	[ "$DDNS_PREV" = hostname ] && def=$(uci -q get "network.$IF.client_endpoint")
	# Without a port added under Client settings; choose_endpoint keeps that.
	def=${def%:*}
	valid_hostname "$def" || def=
	ask_valid "Your hostname, such as vpn.example.com" "$def" valid_hostname "Enter a lowercase hostname such as vpn.example.com."
	DDNS_HOST=$ANSWER
}

# Sets ENDPOINT (what clients connect to), CLIENT_ENDPOINT (stored as
# client_endpoint; empty only for a directly public WAN IP with no DDNS, so the
# page keeps following the WAN address) and OLD_ENDPOINT (what clients used so far).
choose_endpoint() {
	CLIENT_ENDPOINT=
	STORED_ENDPOINT=
	OLD_ENDPOINT=
	if [ "$EXISTING" = 1 ]; then
		STORED_ENDPOINT=$(uci -q get "network.$IF.client_endpoint")
		OLD_ENDPOINT=${STORED_ENDPOINT:-$(existing_ddns_host || printf '%s\n' "$WAN_IP")}
	fi
	# A DDNS or typed hostname is what clients connect to.
	if [ -n "$DDNS_KIND" ]; then
		ENDPOINT=$DDNS_HOST
		# A port added to the same name under Client settings is kept.
		case $STORED_ENDPOINT in
		"$DDNS_HOST":*) valid_endpoint "$STORED_ENDPOINT" && ENDPOINT=$STORED_ENDPOINT ;;
		esac
		CLIENT_ENDPOINT=$ENDPOINT
		if [ "$DDNS_KIND" != hostname ] && [ "$WAN_CLASS" != public ]; then
			say "The WAN address is not public, so the DDNS updater will ask $PUBLIC_IP_URL for your public IP every 10 minutes."
		fi
		return
	fi
	endpoint_without_ddns
}

# Also used when DDNS is skipped during apply.
endpoint_without_ddns() {
	local def=""
	# An address chosen on an earlier run is offered again; a former DDNS name is not.
	[ -n "$DDNS_PREV" ] || def=$STORED_ENDPOINT
	CLIENT_ENDPOINT=
	if [ -z "$def" ]; then
		case $WAN_CLASS in
		public)
			# As the page does: an enabled DDNS name comes before the WAN IP.
			ENDPOINT=$(existing_ddns_host) || ENDPOINT=$WAN_IP
			say "Clients will connect to $ENDPOINT."
			return
			;;
		none) say "This router has no IPv4 address on the WAN." ;;
		*) say "The WAN address $WAN_IP is private, so clients cannot reach it from the internet." ;;
		esac
		if confirm "Look up your public IP address at $PUBLIC_IP_URL?" Y; then
			if def=$(lookup_public_ip); then
				say "Your public IP address is $def."
			else
				def=
				say "The lookup failed."
			fi
		fi
	fi
	ask_valid "Address clients connect to" "$def" endpoint_ok \
		"Enter a public IPv4 address or hostname, optionally with :port, without https://."
	ENDPOINT=$ANSWER
	CLIENT_ENDPOINT=$ANSWER
}

print_summary() {
	local verb=Create traffic="all traffic"
	[ "$EXISTING" = 1 ] && verb=Update
	[ "$HOME_ONLY" = 1 ] && traffic="only home network traffic"
	say ""
	say "Ready to make these changes:"
	say "  - Back up /etc/config to $BACKUP_DIR"
	[ -z "$MISSING" ] || say "  - Install packages: $MISSING"
	say "  - $verb WireGuard interface $IF: UDP port $PORT, address $SERVER_CIDR"
	if [ -n "$CLIENT_SID" ]; then
		say "  - Keep client \"$CLIENT_NAME\" ($CLIENT_ADDR)"
	else
		say "  - Add client \"$CLIENT_NAME\" ($CLIENT_ADDR)"
	fi
	say "  - Clients send $traffic through the VPN and connect to $(endpoint_format "$ENDPOINT" "$PORT")"
	if [ -n "$EXTRA_IPS" ] && [ "$EXTRA_IPS" = "$LAN_HALVES" ]; then
		say "  - Client profiles also list $EXTRA_IPS, so home devices stay reachable from networks on the same range"
	elif [ -z "$EXTRA_IPS" ] && [ -n "$OLD_EXTRA_IPS" ]; then
		say "  - Client profiles no longer list $OLD_EXTRA_IPS"
	fi
	case $DDNS_KIND in
	duckdns) say "  - DDNS: DuckDNS keeps $DDNS_HOST pointing at your public IP (checked before any network change)" ;;
	cloudflare) say "  - DDNS: Cloudflare keeps $DDNS_HOST pointing at your public IP (checked before any network change)" ;;
	*) [ -z "$(uci -q get ddns.wgi_ddns)" ] || say "  - Remove the DDNS setting this installer made earlier" ;;
	esac
	if [ "$EXISTING" = 1 ] && [ -n "$(peer_sections "$IF")" ] &&
		{ [ "$PORT" != "$OLD_PORT" ] || [ "$ENDPOINT" != "$OLD_ENDPOINT" ]; }; then
		say "  - Note: existing clients stop working until they scan a new QR code, because the port or address changes"
	elif [ "$EXISTING" = 1 ] && [ "$EXTRA_IPS" != "$OLD_EXTRA_IPS" ] && [ -n "$(peer_sections "$IF")" ]; then
		say "  - Note: devices already set up keep working, and need a new QR code to get this change"
	fi
	say "  - Firewall: zone $ZONE forwarding to $LAN_ZONE and $WAN_ZONE; rule Allow-WireGuard opens UDP $PORT from $WAN_ZONE"
	say "  - Install the LuCI page VPN > WireGuard Clients"
	say "  - Record the install in $STATE"
	[ -z "$FOREIGN" ] || say "  Left untouched: $FOREIGN"
}

# ---- Applying (phase 2) --------------------------------------------------------

begin_changes() {
	make_backup || fail "Could not write a backup to $BACKUP_DIR."
	say "Backup saved: $BACKUP"
	PHASE=apply
	# A dropped session (or a dead tee after it) must not stop the script mid-change.
	trap '' HUP PIPE
	trap 'fail "Interrupted."' INT TERM
}

end_changes() {
	PHASE=finished
	trap - INT TERM
}

install_packages() {
	local p
	ADDED_PKGS=
	[ -n "$MISSING" ] || return 0
	say "Installing $MISSING (this can take a minute)..."
	# shellcheck disable=SC2086 # MISSING is a list
	if [ "$PKG" = apk ]; then
		run_logged apk update && run_logged apk add $MISSING
	else
		run_logged opkg update && run_logged opkg install $MISSING
	fi || fail "Installing packages failed. See $LOG."
	for p in $MISSING; do
		pkg_installed "$p" || fail "Package $p did not install. See $LOG."
	done
	ADDED_PKGS=$MISSING
}

public_key_of() {
	printf '%s\n' "$1" | wg pubkey
}

# Sets NEW_CLIENT_PUB to the public key of a client added now, empty otherwise.
stage_client() {
	local pub
	NEW_CLIENT_PUB=
	if [ -n "$CLIENT_SID" ]; then
		CLIENT_PRIV=$(uci -q get "network.$CLIENT_SID.private_key")
		return
	fi
	CLIENT_PRIV=$(wg genkey)
	valid_key "$CLIENT_PRIV" || fail "Could not generate the client's private key."
	pub=$(public_key_of "$CLIENT_PRIV")
	valid_key "$pub" || fail "Could not derive the client's public key."
	CLIENT_SID=$(uci -q add network "wireguard_$IF") || fail "Could not add the client."
	u set "network.$CLIENT_SID.description=$CLIENT_NAME"
	u set "network.$CLIENT_SID.public_key=$pub"
	u set "network.$CLIENT_SID.private_key=$CLIENT_PRIV"
	u add_list "network.$CLIENT_SID.allowed_ips=$CLIENT_ADDR"
	NEW_CLIENT_PUB=$pub
}

stage_network() {
	SERVER_PRIV=$(uci -q get "network.$IF.private_key")
	if ! valid_key "$SERVER_PRIV"; then
		SERVER_PRIV=$(wg genkey)
		valid_key "$SERVER_PRIV" || fail "Could not generate the server key."
	fi
	ensure_section network "$IF" interface
	uci_set "network.$IF.proto" wireguard
	uci_set "network.$IF.private_key" "$SERVER_PRIV"
	uci_set "network.$IF.listen_port" "$PORT"
	[ "$EXISTING" = 1 ] || uci_list "network.$IF.addresses" "$SERVER_CIDR"
	uci_set "network.$IF.client_home_only" "$HOME_ONLY"
	if [ -n "$EXTRA_IPS" ]; then
		uci_set "network.$IF.client_extra_ips" "$EXTRA_IPS"
	else
		uci_unset "network.$IF.client_extra_ips"
	fi
	if [ -n "$CLIENT_ENDPOINT" ]; then
		uci_set "network.$IF.client_endpoint" "$CLIENT_ENDPOINT"
	else
		uci_unset "network.$IF.client_endpoint"
	fi
	stage_client
}

stage_firewall() {
	ensure_section firewall wgi_zone zone
	uci_set firewall.wgi_zone.name "$ZONE"
	uci_set firewall.wgi_zone.input ACCEPT
	uci_set firewall.wgi_zone.output ACCEPT
	uci_set firewall.wgi_zone.forward REJECT
	uci_list firewall.wgi_zone.network "$IF"
	ensure_section firewall wgi_fwd_lan forwarding
	uci_set firewall.wgi_fwd_lan.src "$ZONE"
	uci_set firewall.wgi_fwd_lan.dest "$LAN_ZONE"
	ensure_section firewall wgi_fwd_wan forwarding
	uci_set firewall.wgi_fwd_wan.src "$ZONE"
	uci_set firewall.wgi_fwd_wan.dest "$WAN_ZONE"
	ensure_section firewall wgi_rule rule
	uci_set firewall.wgi_rule.name Allow-WireGuard
	uci_set firewall.wgi_rule.src "$WAN_ZONE"
	uci_set firewall.wgi_rule.proto udp
	uci_set firewall.wgi_rule.dest_port "$PORT"
	uci_set firewall.wgi_rule.target ACCEPT
}

stage_state() {
	# "true", not ":": a failed redirection on a special builtin exits dash and ash.
	[ -f "$STATE" ] || true >"$STATE" || fail "Could not create $STATE."
	ensure_section wg_installer main installer
	uci_set wg_installer.main.iface "$IF"
	# The snapshot from before the first install, and the release it was taken on.
	if [ -z "$(uci -q get wg_installer.main.backup)" ]; then
		uci_set wg_installer.main.backup "$BACKUP"
		uci_set wg_installer.main.release "$(openwrt_release)"
	fi
	# shellcheck disable=SC2046 # a list
	[ -z "$ADDED_PKGS" ] ||
		uci_list wg_installer.main.packages $(merge_words "$(uci -q get wg_installer.main.packages) $ADDED_PKGS")
	# The provider chosen, so a second run can offer to keep it.
	if [ -n "$DDNS_KIND" ]; then
		uci_set wg_installer.main.ddns "$DDNS_KIND"
	else
		uci_unset wg_installer.main.ddns
	fi
}

# ---- DDNS (phase 2 step 3) -------------------------------------------------------

stage_ddns() {
	[ -f /etc/config/ddns ] || true >/etc/config/ddns || fail "Could not create /etc/config/ddns."
	ensure_section ddns wgi_ddns service
	uci_set ddns.wgi_ddns.enabled 1
	if [ "$DDNS_KIND" = duckdns ]; then
		uci_set ddns.wgi_ddns.service_name duckdns.org
		uci_unset ddns.wgi_ddns.username
	else
		uci_set ddns.wgi_ddns.service_name cloudflare.com-v4
		uci_set ddns.wgi_ddns.username Bearer
	fi
	uci_set ddns.wgi_ddns.lookup_host "$DDNS_HOST"
	uci_set ddns.wgi_ddns.domain "$DDNS_DOMAIN"
	[ -z "$DDNS_TOKEN" ] || uci_set ddns.wgi_ddns.password "$DDNS_TOKEN"
	uci_set ddns.wgi_ddns.use_https 1
	uci_set ddns.wgi_ddns.interface "$WAN_IF"
	# A private WAN address would be refused (upd_privateip 0), so behind another
	# router the updater asks the web; ip_url left empty would mean checkip.dyndns.com.
	if [ "$WAN_CLASS" = public ]; then
		uci_set ddns.wgi_ddns.ip_source network
		uci_set ddns.wgi_ddns.ip_network "$WAN_IF"
		uci_unset ddns.wgi_ddns.ip_url
	else
		uci_set ddns.wgi_ddns.ip_source web
		uci_set ddns.wgi_ddns.ip_url "$PUBLIC_IP_URL"
		uci_unset ddns.wgi_ddns.ip_network
	fi
}

# Stops the updater while the section still exists (24.10 stops only configured
# sections), then removes it.
remove_ddns_section() {
	uci -q get ddns.wgi_ddns >/dev/null || return 0
	ddns_service stop
	u delete ddns.wgi_ddns
	u commit ddns
	ddns_service start
	stop_stray_updater
	say "Removed the DDNS setting this installer made."
}

ddns_provider() {
	if [ "$DDNS_KIND" = cloudflare ]; then echo Cloudflare; else echo DuckDNS; fi
}

# Restarts the updater and waits for its marker, which it writes only after the
# provider accepted an update (or, for Cloudflare, found the record already right).
# The old marker survives a restart and would make the updater send nothing for
# 72 hours when DNS already matches, so it is removed first.
# Returns 0 when accepted (working, or DNS not matching yet), 1 when not.
verify_ddns() {
	local provider i=0 ip
	provider=$(ddns_provider)
	ddns_service stop
	rm -f "$DDNS_MARKER"
	rm -f "$DDNS_LOG"
	run_logged /etc/init.d/ddns enable
	run_logged /etc/init.d/ddns start
	say "Waiting up to $DDNS_WAIT seconds for $provider to accept $DDNS_HOST..."
	# The log was removed above, so a refusal line in it is from this attempt.
	while [ ! -e "$DDNS_MARKER" ] && [ "$i" -lt "$DDNS_WAIT" ] &&
		! grep -q -e 'IP update not accepted' -e 'No update send' "$DDNS_LOG" 2>/dev/null; do
		sleep 3
		i=$((i + 3))
	done
	if [ ! -e "$DDNS_MARKER" ]; then
		say "$provider did not accept the update. Last lines of $DDNS_LOG (token hidden):"
		tail -n 8 "$DDNS_LOG" 2>/dev/null | mask_token "$(uci -q get ddns.wgi_ddns.password)" |
			while IFS= read -r line; do say "  $line"; done
		if grep -q "Could not detect 'record id'" "$DDNS_LOG" 2>/dev/null; then
			say "Cloudflare has no A record for $DDNS_HOST. Create one set to DNS only, then try again."
		elif grep -q "Could not detect 'zone id'" "$DDNS_LOG" 2>/dev/null; then
			say "Cloudflare did not find the zone with this token. Check the zone and the token's Zone:Read and DNS:Edit permissions."
		fi
		return 1
	fi
	# The updater writes the marker just before its success line.
	i=0
	while ip=$(ddns_updated_ip "$DDNS_LOG") && [ -z "$ip" ] && [ "$i" -lt 5 ]; do
		sleep 1
		i=$((i + 1))
	done
	if [ -n "$ip" ] && resolveip -4 -t 5 "$DDNS_HOST" 2>/dev/null | grep -Fqx "$ip"; then
		say "DDNS works: $DDNS_HOST points to $ip."
	else
		say "$provider accepted the update${ip:+ to $ip}, but $DDNS_HOST does not resolve to it yet. DNS changes can take a few minutes."
		[ "$DDNS_KIND" != cloudflare ] ||
			say "In Cloudflare the record must be set to DNS only (grey cloud), not Proxied."
	fi
	return 0
}

# Enter keeps the token just tried, for when the fix was elsewhere (a missing
# Cloudflare record, say).
retype_token() {
	if [ "$DDNS_KIND" = duckdns ]; then
		TOKEN_CHECK=valid_duckdns_token
		ask_valid "DuckDNS token (Enter keeps the current one)" "" token_or_keep \
			"Paste the token from duckdns.org: hex digits and -."
	else
		TOKEN_CHECK=valid_cloudflare_token
		ask_valid "Cloudflare API token (Enter keeps the current one)" "" token_or_keep \
			"Paste the API token: letters, digits, - and _."
	fi
	[ -z "$ANSWER" ] && return
	DDNS_TOKEN=$ANSWER
	uci_set ddns.wgi_ddns.password "$DDNS_TOKEN"
}

# Skipping leaves no wgi_ddns behind and asks for the address clients use instead.
skip_ddns() {
	remove_ddns_section
	DDNS_KIND=
	endpoint_without_ddns
}

# Phase 2 step 3, before any network change, so a rejected token can be retyped.
setup_ddns() {
	case $DDNS_KIND in
	duckdns | cloudflare) ;;
	*)
		remove_ddns_section
		return
		;;
	esac
	stage_ddns
	if [ -z "$(uci changes ddns 2>/dev/null)" ]; then
		say "DDNS settings for $DDNS_HOST are unchanged."
		return
	fi
	while :; do
		u commit ddns
		verify_ddns && return
		say "  1) Try again (type a new token, or Enter to keep it)"
		say "  2) Keep these DDNS settings and continue"
		say "  3) Skip DDNS"
		ask_valid "Choose 1, 2 or 3" 1 valid_choice3 "Type 1, 2 or 3."
		case $ANSWER in
		1) retype_token ;;
		2) return ;;
		3)
			skip_ddns
			return
			;;
		esac
	done
}

# When another program holds the port, netifd still reports the interface up and
# "wg show" still prints the port, but the kernel leaves the device down, so its
# IFF_UP flag (bit 0 of /sys/class/net/<if>/flags) is checked too.
wait_listening() {
	local i=0 flags
	while [ "$i" -lt 60 ]; do
		flags=$(cat "/sys/class/net/$IF/flags" 2>/dev/null)
		case $flags in 0x[0-9a-fA-F]*) ;; *) flags=0 ;; esac
		[ "$(ubus call "network.interface.$IF" status 2>/dev/null | jsonfilter -e '@.up')" = true ] &&
			[ "$(wg show "$IF" listen-port 2>/dev/null)" = "$PORT" ] &&
			[ $((flags & 1)) = 1 ] && return 0
		sleep 1
		i=$((i + 1))
	done
	return 1
}

# The reload status is not trusted; the interface coming up listening is the check.
start_vpn() {
	if ubus call network get_proto_handlers 2>/dev/null | grep -q '"wireguard"'; then
		run_logged /etc/init.d/network reload
	else
		say "Restarting the network so it loads WireGuard; a remote session may pause."
		run_logged /etc/init.d/network restart
	fi
	run_logged /etc/init.d/firewall reload || fail "The firewall did not accept the new rules."
	wait_listening || fail "$IF did not come up listening on UDP port $PORT. Another program may be using that port."
	# A reload does not hand a new client to an interface that is already up, and
	# restarting the interface would drop every other client for a moment.
	if [ -n "$NEW_CLIENT_PUB" ]; then
		run_logged wg set "$IF" peer "$NEW_CLIENT_PUB" allowed-ips "$CLIENT_ADDR" ||
			fail "$IF did not accept the new client."
	fi
	say "$IF is up and listening on UDP port $PORT."
}

# address: waits up to 10 seconds for a DNS listener there: a line of "netstat -lnu"
# whose local address field is exactly that address, or every address, on port 53.
wait_dns() {
	local i=0
	while [ "$i" -lt 10 ]; do
		netstat -lnu 2>/dev/null | awk -v a="$1:53" '
			$4 == a || $4 == "0.0.0.0:53" || $4 == ":::53" { found = 1 }
			END { exit !found }' && return 0
		sleep 1
		i=$((i + 1))
	done
	return 1
}

# Decided once the interface is up. Profiles get the router's VPN address for DNS:
# its LAN address may be another router's on a network that uses the same range.
# The LAN address stays only when nothing answers on the VPN address, and a
# server chosen in the page is left alone.
set_client_dns() {
	local vpn="${SERVER_CIDR%/*}" old
	old=$(uci -q get "network.$IF.client_dns")
	[ -z "$old" ] || [ "$old" = "$LAN_IP" ] || return 0
	if wait_dns "$vpn"; then
		uci_set "network.$IF.client_dns" "$vpn"
		[ -z "$old" ] || say "Client profiles now use $vpn for DNS instead of $LAN_IP; devices already set up keep working."
	elif [ -n "$LAN_IP" ]; then
		uci_set "network.$IF.client_dns" "$LAN_IP"
		say "Nothing answers DNS on $vpn, so client profiles use $LAN_IP for DNS."
	else
		say "Nothing answers DNS on $vpn, and this router has no LAN address to use instead. Set a DNS server under Client settings in LuCI."
	fi
	[ -z "$(uci changes network 2>/dev/null)" ] || u commit network
}

apply_setup() {
	local c
	begin_changes
	install_packages
	# DDNS before any network change, so a rejected token can be retyped.
	setup_ddns
	stage_network
	stage_firewall
	stage_state
	for c in network firewall wg_installer; do
		u commit "$c"
	done
	start_vpn
	set_client_dns
	end_changes
}

# ---- Finishing (phase 3) -------------------------------------------------------

sha256_of() {
	sha256sum "$1" 2>/dev/null | awk '{ print $1 }'
}

# The VPN works without the page, so a failure here is reported, not rolled back.
# A copy beside this script is used only if it is the pinned version; otherwise
# (missing, or an older copy left in /tmp) the page is downloaded.
install_page() {
	local src tmp="" out rc
	src=$(dirname "$0")/wg-clients-install.sh
	if [ ! -f "$src" ] || [ "$(sha256_of "$src")" != "$WGC_SHA256" ]; then
		tmp=$(mktemp /tmp/wg-clients.XXXXXX) || tmp=
		src=$tmp
		if [ -z "$tmp" ] || ! run_logged wget -q -O "$tmp" "$RAW_BASE/wg-clients-install.sh"; then
			say "Could not download the LuCI page."
			src=
		fi
	fi
	if [ -n "$src" ] && [ "$(sha256_of "$src")" != "$WGC_SHA256" ]; then
		say "$src does not match the version this installer expects."
		src=
	fi
	if [ -n "$src" ]; then
		out=$(sh "$src" 2>&1)
		rc=$?
		say "$out"
		[ "$rc" = 0 ] || say "The LuCI page installer exited with status $rc."
	fi
	[ -z "$tmp" ] || rm -f "$tmp"
	if [ -z "$src" ] || [ "$rc" != 0 ]; then
		say "The VPN works without the LuCI page. Run this script again to retry installing it."
	fi
}

remove_page() {
	# shellcheck disable=SC2086 # PAGE_FILES is a list
	rm -f $PAGE_FILES
	rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache
	run_logged /etc/init.d/rpcd reload
}

explain_wan() {
	case $WAN_CLASS in
	private)
		say ""
		say "Your router's WAN address $WAN_IP is private: it sits behind another router or modem."
		say "On that modem, forward UDP port $PORT to $WAN_IP, or clients cannot connect from outside."
		say "Help: $REPO_URL#port-forwarding-and-cgnat"
		;;
	cgnat)
		say ""
		say "Your router's WAN address $WAN_IP is in 100.64.0.0/10: your provider uses CGNAT."
		say "Port forwarding cannot work behind CGNAT. Ask your provider for a public IPv4 address,"
		say "or use IPv6 or a relay service instead."
		say "Help: $REPO_URL#port-forwarding-and-cgnat"
		;;
	none)
		say ""
		say "Your router has no IPv4 address on the WAN, so clients may not be able to connect."
		say "Help: $REPO_URL#port-forwarding-and-cgnat"
		;;
	esac
}

show_qr() {
	local dns lan_net="" allowed server_pub qr width cols
	server_pub=$(public_key_of "$SERVER_PRIV")
	dns=$(uci -q get "network.$IF.client_dns")
	[ -n "$dns" ] || dns=${SERVER_CIDR%/*}
	[ -z "$LAN_SUB" ] || lan_net=$(ip4 net "$LAN_SUB")
	allowed=$(client_allowed_ips "$HOME_ONLY" "$lan_net" "$SUBNET" "$(stored_extra_ips)")
	# Piped, not captured: capturing would drop the config's final newline.
	if ! qr=$(client_config "$CLIENT_PRIV" "$CLIENT_ADDR" "$dns" "$server_pub" "$allowed" \
		"$(endpoint_format "$ENDPOINT" "$PORT")" "$CLIENT_PSK" | qrencode -t ansiutf8); then
		say "Could not draw the QR code. Open VPN > WireGuard Clients in LuCI to get it."
		return
	fi
	# ansiutf8 draws two rows of modules per line, and a code with its margin is an
	# odd number of modules wide, so it needs 2 * lines - 1 columns.
	width=$(($(printf '%s\n' "$qr" | wc -l) * 2 - 1))
	cols=$(stty size 2>/dev/null | awk '{ print $2 }')
	say ""
	case $cols in
	'' | 0 | *[!0-9]*)
		# Stock OpenWrt has no stty, so the width is usually unknown.
		say "The QR code needs a terminal at least $width columns wide. If it looks broken, widen the window, or scan it from VPN > WireGuard Clients in LuCI."
		;;
	*)
		[ "$cols" -ge "$width" ] ||
			say "This terminal is $cols columns wide and the QR code needs $width. Widen the window, or scan it from VPN > WireGuard Clients in LuCI."
		;;
	esac
	say "Scan this with the WireGuard app for client \"$CLIENT_NAME\":"
	printf '%s\n' "$qr"
}

finish_setup() {
	install_page
	explain_wan
	show_qr
	say "Log: $LOG"
}

# ---- Actions -------------------------------------------------------------------

choose_action() {
	say "WireGuard was set up here by this installer (interface $INSTALLED)."
	say "  1) Run setup again (keeps keys and clients)"
	say "  2) Roll back to the settings from before the first install"
	say "  3) Uninstall"
	say "  4) Quit"
	ask_valid "Choose 1, 2, 3 or 4" 1 valid_choice "Type 1, 2, 3 or 4."
	case $ANSWER in
	1) ACTION=setup ;;
	2) ACTION=rollback ;;
	3) ACTION=uninstall ;;
	4) ACTION=quit ;;
	esac
}

do_setup() {
	check_release
	[ -z "$FOREIGN" ] || say "Found WireGuard interfaces this installer did not create; they will not be changed: $FOREIGN"
	detect_network
	ask_port
	ask_subnet
	ask_mode
	ask_lan_clash
	ask_client
	ask_ddns
	choose_endpoint
	check_packages
	print_summary
	confirm "Apply?" Y || unchanged
	apply_setup
	finish_setup
}

do_rollback() {
	local snapshot taken now
	snapshot=$(uci -q get wg_installer.main.backup)
	[ -f "$snapshot" ] || fail "The snapshot from before the first install is missing, so rollback is not possible. Uninstall instead."
	say "Rollback puts every settings file back as it was in $snapshot, taken before the first install,"
	say "and removes this installer's own settings and the LuCI page. Other changes made to those files since are undone too;"
	say "settings files of packages installed since then are kept."
	# Snapshots survive firmware upgrades, and 24.10 and 25.12 store some settings differently.
	taken=$(uci -q get wg_installer.main.release)
	now=$(openwrt_release)
	if [ -z "$taken" ]; then
		say "The snapshot does not record which OpenWrt release it was taken on, so this cannot tell whether it suits OpenWrt $now. If the firmware was upgraded to another release since, uninstall instead."
	elif [ "${taken%.*}" != "${now%.*}" ]; then
		say "The snapshot was taken on OpenWrt $taken, and this router now runs $now. Settings saved by another release may not work on this one: uninstall instead."
	fi
	confirm "Roll back?" N || unchanged
	begin_changes
	restore_backup "$snapshot" || fail "Could not restore $snapshot."
	reload_services || fail "The firewall did not reload."
	end_changes
	# After the last step that can fail: a failure restores the settings, and the
	# page has to be there still.
	remove_page
	say "Rolled back. The settings from just before the rollback are saved in $BACKUP."
	say "Reboot the router so every restored setting takes effect."
}

# package list: true when it holds DDNS packages that an enabled DDNS setting
# other than this installer's still needs.
ddns_packages_in_use() {
	case $1 in
	*ddns*) existing_ddns_host >/dev/null ;;
	*) return 1 ;;
	esac
}

do_uninstall() {
	local pkgs remove_pkgs=0 sid s p
	pkgs=$(uci -q get wg_installer.main.packages)
	say "Uninstall removes what this installer added: interface $INSTALLED and its clients, its firewall zone, forwardings and rule, its DDNS setting, the LuCI page and $STATE."
	confirm "Uninstall?" N || unchanged
	if [ -n "$pkgs" ]; then
		if [ -n "$FOREIGN" ]; then
			say "Keeping the packages it installed ($pkgs), because other WireGuard interfaces use them."
		elif ddns_packages_in_use "$pkgs"; then
			say "Keeping the packages it installed ($pkgs), because another DDNS setting uses them."
		elif confirm "Also remove the packages it installed ($pkgs)?" N; then
			remove_pkgs=1
		fi
	fi
	begin_changes
	# The recorded name; the interface itself only while it is still our WireGuard one.
	for sid in $(peer_sections "$INSTALLED"); do
		u delete "network.$sid"
	done
	[ "$EXISTING" = 0 ] || u delete "network.$INSTALLED"
	for s in wgi_zone wgi_fwd_lan wgi_fwd_wan wgi_rule; do
		if uci -q get "firewall.$s" >/dev/null; then
			u delete "firewall.$s"
		fi
	done
	remove_ddns_section
	u commit network
	u commit firewall
	rm -f "$STATE" || fail "Could not remove $STATE."
	reload_services || fail "The firewall did not reload."
	end_changes
	# After the last step that can fail: a failure restores the settings, and the
	# page has to be there still.
	remove_page
	if [ "$remove_pkgs" = 1 ]; then
		# Judged by what is left, not by the exit status: opkg exits 255 after
		# removing a package and its orphans when one dependency (kmod-wireguard) stays.
		for p in $pkgs; do
			if [ "$PKG" = apk ]; then
				run_logged apk del "$p"
			else
				run_logged opkg remove --autoremove "$p"
			fi
			! pkg_installed "$p" || say "Could not remove package $p. See $LOG."
		done
	fi
	say "Uninstalled. The settings from before uninstalling are saved in $BACKUP."
	say "The backups in $BACKUP_DIR hold private keys and are kept through firmware upgrades."
	say "If you no longer need them, delete them with: rm -rf ${BACKUP_DIR%/*} $KEEP_FILE"
}

main() {
	case ${1:-} in
	'' | rollback | uninstall) ;;
	*)
		printf 'Usage: sh %s [rollback|uninstall]\n' "$0"
		exit 2
		;;
	esac
	(umask 077 && : >>"$LOG" && chmod 600 "$LOG") 2>/dev/null
	printf '== %s: wg-install %s\n' "$(date)" "${1:-}" >>"$LOG" 2>/dev/null
	preflight
	detect_interfaces
	ACTION=${1:-setup}
	if [ -n "$INSTALLED" ]; then
		[ -n "${1:-}" ] || choose_action
	elif [ -n "${1:-}" ]; then
		fail "This installer has not set up WireGuard on this router, so there is nothing to undo."
	fi
	case $ACTION in
	setup) do_setup ;;
	rollback) do_rollback ;;
	uninstall) do_uninstall ;;
	quit) unchanged ;;
	esac
}

# tests/unit.sh sets WGI_SOURCED=1 (a plain shell variable) before sourcing this
# file, to load the functions without running main. Neither dash nor BusyBox ash
# has a portable way to tell that a file is being sourced, so this is the signal.
[ "${WGI_SOURCED:-}" = 1 ] || main "$@"
