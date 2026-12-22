#!/bin/sh
# WireGuard Clients: a small wg-easy style page for LuCI (VPN > WireGuard Clients)
# Install:  sh wg-clients-install.sh
# Remove:   sh wg-clients-install.sh remove     (leaves your clients alone)

VIEW=/www/luci-static/resources/view/wg-clients.js
MENU=/usr/share/luci/menu.d/luci-app-wg-clients.json
ACL=/usr/share/rpcd/acl.d/luci-app-wg-clients.json
KEEP=/lib/upgrade/keep.d/luci-app-wg-clients

reload_luci() {
	rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache
	/etc/init.d/rpcd reload
}

# half a page is worse than none (a broken file, or a menu entry without its page), so drop all of it
fail() {
	rm -f "$VIEW" "$MENU" "$ACL" "$KEEP"
	echo "Could not write $1 (is the overlay full?), stopping."
	exit 1
}

if [ "$1" = "remove" ]; then
	rm -f "$VIEW" "$MENU" "$ACL" "$KEEP"
	reload_luci
	echo "Removed. Your WireGuard clients still work."
	exit 0
fi

if [ ! -d /www/luci-static/resources ]; then
	echo "LuCI is not installed (/www/luci-static/resources is missing), stopping."
	exit 1
fi

if [ ! -f /www/luci-static/resources/protocol/wireguard.js ]; then
	echo "Installing luci-proto-wireguard..."
	if command -v apk >/dev/null; then
		apk update && apk add luci-proto-wireguard
	else
		opkg update && opkg install luci-proto-wireguard
	fi || { echo "Could not install luci-proto-wireguard, stopping."; exit 1; }
	NEW_PROTO=1
fi

mkdir -p "${VIEW%/*}" "${MENU%/*}" "${ACL%/*}" "${KEEP%/*}" ||
	{ echo "Could not create the page's folders, stopping."; exit 1; }

cat > "$MENU" <<'WG_CLIENTS_EOF' || fail "$MENU"
{
	"admin/vpn/wg-clients": {
		"title": "WireGuard Clients",
		"order": 10,
		"action": {
			"type": "view",
			"path": "wg-clients"
		},
		"depends": {
			"acl": [ "luci-app-wg-clients" ]
		}
	}
}
WG_CLIENTS_EOF

cat > "$ACL" <<'WG_CLIENTS_EOF' || fail "$ACL"
{
	"luci-app-wg-clients": {
		"description": "Manage WireGuard clients",
		"read": {
			"ubus": {
				"luci.wireguard": [ "getWgInstances" ],
				"network.interface": [ "dump" ],
				"uci": [ "changes", "get" ]
			},
			"uci": [ "ddns", "network" ]
		},
		"write": {
			"file": {
				"/sbin/ifup": [ "exec" ],
				"/usr/bin/wg set *": [ "exec" ]
			},
			"ubus": {
				"file": [ "exec" ],
				"luci.wireguard": [ "generateKeyPair", "getPublicAndPrivateKeyFromPrivate" ]
			},
			"uci": [ "network" ]
		}
	}
}
WG_CLIENTS_EOF

cat > "$VIEW" <<'WG_CLIENTS_EOF' || fail "$VIEW"
'use strict';
'require view';
'require rpc';
'require poll';
'require dom';
'require uci';
'require ui';
'require fs';
'require network';
'require uqr';

/* WireGuard rehandshakes about every 2 minutes, so 3 minutes of silence = offline */
const ONLINE_SECS = 180;

/* Our configs send a keepalive every 25 s, so a connected client's received bytes
 * grow at least that often: no growth for a minute = offline */
const ACTIVE_MS = 60000;

const callStatus = rpc.declare({
	object: 'luci.wireguard',
	method: 'getWgInstances'
});

const callGenerateKeys = rpc.declare({
	object: 'luci.wireguard',
	method: 'generateKeyPair',
	expect: { keys: {} }
});

const callPublicKey = rpc.declare({
	object: 'luci.wireguard',
	method: 'getPublicAndPrivateKeyFromPrivate',
	params: [ 'privkey' ],
	expect: { keys: {} }
});

const callApply = rpc.declare({
	object: 'uci',
	method: 'apply',
	params: [ 'timeout', 'rollback' ],
	reject: true
});

/* ---- helpers ---------------------------------------------------------- */

function ipToInt(ip) {
	const m = String(ip).match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
	if (!m || m.slice(1).some(n => +n > 255))
		return null;
	return m.slice(1).reduce((acc, n) => acc * 256 + +n, 0);
}

function intToIp(n) {
	return [ 24, 16, 8, 0 ].map(s => Math.floor(n / Math.pow(2, s)) % 256).join('.');
}

function parseCidr(cidr) {
	const parts = String(cidr).split('/');
	const ip = ipToInt(parts[0]);
	const bits = parts.length > 1 ? +parts[1] : 32;
	if (ip == null || !(bits >= 0 && bits <= 32))
		return null;
	const size = Math.pow(2, 32 - bits);
	const start = Math.floor(ip / size) * size;
	return { ip, bits, start, end: start + size - 1 };
}

function isPrivateIp(host) {
	const n = ipToInt(host);
	return n != null && [ '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10' ].some(c => {
		const r = parseCidr(c);
		return n >= r.start && n <= r.end;
	});
}

function wgInterfaces() {
	return uci.sections('network', 'interface').filter(s => s.proto == 'wireguard');
}

function wgPeers(iface) {
	return uci.sections('network', 'wireguard_' + iface);
}

function findPeer(iface, pubkey) {
	const peer = wgPeers(iface).find(p => p.public_key == pubkey);
	if (!peer)
		throw new Error(_('That client no longer exists. Reload the page.'));
	return peer;
}

function serverSubnet(iface) {
	return L.toArray(uci.get('network', iface, 'addresses')).map(parseCidr).find(c => c && c.bits < 31);
}

function nextFreeIp(iface) {
	const net = serverSubnet(iface);
	if (!net)
		throw new Error(_('Interface %s needs an IPv4 address with a subnet, for example 10.9.0.1/24.').format(iface));

	const used = wgPeers(iface)
		.flatMap(p => L.toArray(p.allowed_ips))
		.map(parseCidr)
		.filter(c => c && c.bits > net.bits);

	for (let n = net.start + 1; n < net.end; n++)
		if (n != net.ip && !used.some(c => n >= c.start && n <= c.end))
			return intToIp(n);

	throw new Error(_('No free addresses left in the %s subnet.').format(iface));
}

function clientDefaults(iface, wanIps, lanIp, lanNet) {
	const ddns = uci.sections('ddns', 'service').find(s => s.enabled == '1' && s.lookup_host);
	const net = serverSubnet(iface);
	const server = uci.get('network', iface);
	/* as "uci get" prints it, so the installer's configs carry the same text */
	const extra = server.client_extra_ips;
	const extraIps = Array.isArray(extra) ? extra.join(' ') : extra || '';

	return {
		endpoint: server.client_endpoint || ddns?.lookup_host || wanIps.find(ip => !isPrivateIp(ip)) || wanIps[0] || '',
		dns: server.client_dns || (net ? intToIp(net.ip) : lanIp) || '',
		homeOnly: server.client_home_only == '1',
		homeNets: [
			lanNet,
			net ? '%s/%d'.format(intToIp(net.start), net.bits) : null
		].filter(n => n),
		/* anything but addresses counts as not set, so a hand-edited value cannot add lines to a config */
		extraIps: /^[0-9.\/, ]+$/.test(extraIps) ? extraIps : ''
	};
}

function buildConfig(iface, peer, serverPub, defs) {
	const port = uci.get('network', iface, 'listen_port') || '51820';
	const endpoint = /:\d+$/.test(defs.endpoint) ? defs.endpoint : defs.endpoint + ':' + port;

	return [
		'[Interface]',
		'PrivateKey = ' + peer.private_key,
		'Address = ' + L.toArray(peer.allowed_ips).join(', '),
		defs.dns ? 'DNS = ' + defs.dns : null,
		'',
		'[Peer]',
		'PublicKey = ' + serverPub,
		peer.preshared_key ? 'PresharedKey = ' + peer.preshared_key : null,
		'AllowedIPs = ' + (defs.homeOnly ? defs.homeNets.join(', ') : '0.0.0.0/0, ::/0') + (defs.extraIps ? ', ' + defs.extraIps : ''),
		'Endpoint = ' + endpoint,
		'PersistentKeepalive = 25',
		''
	].filter(l => l != null).join('\n');
}

/* The WireGuard apps use the file name as tunnel name: max 15 safe characters */
function configFilename(name) {
	return (String(name || '').replace(/[^A-Za-z0-9_=+.-]+/g, '-').replace(/^-+|-+$/g, '').substring(0, 15) || 'client') + '.conf';
}

function agoText(ts) {
	if (!ts)
		return _('Never');
	const s = Math.max(0, Math.floor(Date.now() / 1000 - ts));
	if (s < 60)
		return _('%ds ago').format(s);
	if (s < 3600)
		return _('%dm ago').format(s / 60);
	if (s < 86400)
		return _('%dh ago').format(s / 3600);
	return _('%dd ago').format(s / 86400);
}

function showError(err) {
	ui.hideModal();
	ui.addNotification(null, E('p', [ err?.message || String(err) ]), 'danger');
}

/* ---- view -------------------------------------------------------------- */

return view.extend({
	load() {
		return this.reload();
	},

	reload() {
		uci.unload([ 'network', 'ddns' ]);
		return Promise.all([
			uci.load('network'),
			L.resolveDefault(uci.load('ddns')),
			L.resolveDefault(callStatus(), {})
		]).then(res => { this.status = res[2] || {}; this.track(this.status); });
	},

	/* Remember per client, by the browser's monotonic clock, when its received
	 * bytes last grew. Growth seen now happened after the previous sample, so it
	 * is dated then and slow polling never makes a client look online. A smaller
	 * count means the interface restarted: just start counting from it. Clients
	 * missing from this sample (disabled, deleted, interface down) are forgotten,
	 * and after a minute without samples (hidden tab) watching starts over. */
	track(status) {
		const now = performance.now();
		const seen = {};

		for (const iface in status)
			for (const p of status[iface]?.peers || []) {
				const key = iface + ' ' + p.public_key;
				const last = this.seen?.[key];
				const rx = +p.transfer_rx || 0;

				seen[key] = last && now - last.at < ACTIVE_MS
					? { since: last.since, at: now, rx, grew: rx > last.rx ? last.at : last.grew }
					: { since: now, at: now, rx, grew: null };
			}

		this.seen = seen;
	},

	/* Commit a change to /etc/config/network, then hand it to WireGuard.
	 * mutate() edits uci and returns the arguments for "wg set <iface>", which
	 * updates one peer without disturbing the others. If it returns null, or the
	 * live update fails, the whole interface is restarted instead. */
	commit(iface, mutate) {
		return uci.changes().then(changes => {
			if (Object.keys(changes || {}).length)
				throw new Error(_('LuCI has other unsaved changes pending. Apply or revert those first (top right), then try again.'));
			return this.reload();
		}).then(() => {
			const live = mutate();

			return uci.save()
				.then(() => callApply(0, false))
				.then(() => {
					if (uci.get('network', iface, 'disabled') == '1')
						return;

					const restart = () => fs.exec('/sbin/ifup', [ iface ]);

					if (!live || !this.status[iface])
						return restart();

					return fs.exec('/usr/bin/wg', [ 'set', iface ].concat(live))
						.then(res => res.code == 0 ? null : restart(), restart);
				});
		}).then(() => this.reload()).then(() => this.refresh());
	},

	getDefaults(iface) {
		/* an installer run or another tab may have changed the settings since they were loaded */
		return this.reload().then(() => Promise.all([
			network.getWANNetworks(),
			network.getNetwork('lan')
		])).then(([ wans, lan ]) => {
			const wanIps = wans.flatMap(w => w.getIPAddrs()).map(a => a.split('/')[0]);
			const lanCidr = lan ? parseCidr(lan.getIPAddrs()[0]) : null;

			return clientDefaults(iface, wanIps,
				lanCidr ? intToIp(lanCidr.ip) : null,
				lanCidr ? '%s/%d'.format(intToIp(lanCidr.start), lanCidr.bits) : null);
		});
	},

	/* ---- actions ---- */

	handleAdd(iface) {
		const input = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'id': 'wgc-name', 'placeholder': _('My phone'), 'maxlength': 40 });
		const error = E('div', { 'class': 'alert-message warning', 'style': 'display:none' });

		const submit = () => {
			const name = input.value.trim();
			let problem = null;

			if (!name)
				problem = _('Enter a name.');
			else if (wgPeers(iface).some(p => p.description == name))
				problem = _('There is already a client with that name.');

			if (problem) {
				dom.content(error, [ problem ]);
				error.style.display = '';
				return;
			}

			let pubkey;

			return callGenerateKeys().then(keys => {
				if (!keys.priv || !keys.pub)
					throw new Error(_('The router could not generate keys.'));
				pubkey = keys.pub;

				return this.commit(iface, () => {
					const ip = nextFreeIp(iface) + '/32';
					const sid = uci.add('network', 'wireguard_' + iface);

					uci.set('network', sid, 'description', name);
					uci.set('network', sid, 'public_key', keys.pub);
					uci.set('network', sid, 'private_key', keys.priv);
					uci.set('network', sid, 'allowed_ips', [ ip ]);

					return [ 'peer', keys.pub, 'allowed-ips', ip ];
				});
			}).then(() => this.handleShow(iface, pubkey)).catch(showError);
		};

		const button = E('button', { 'class': 'btn cbi-button-positive important', 'click': ui.createHandlerFn(this, submit) }, [ _('Add') ]);
		input.addEventListener('keydown', ev => { if (ev.key == 'Enter') button.click(); });

		ui.showModal(_('Add client'), [
			E('label', { 'for': 'wgc-name', 'style': 'display:block;margin-bottom:.5em' }, [ _('Name') ]),
			input,
			error,
			E('div', { 'class': 'right', 'style': 'margin-top:1em' }, [
				E('button', { 'class': 'btn', 'click': ui.hideModal }, [ _('Cancel') ]),
				' ',
				button
			])
		]);
		input.focus();
	},

	handleShow(iface, pubkey) {
		const peer = findPeer(iface, pubkey);

		return Promise.all([
			callPublicKey(uci.get('network', iface, 'private_key')),
			this.getDefaults(iface)
		]).then(([ server, defs ]) => {
			if (!server.pub)
				throw new Error(_('Interface %s has no valid private key.').format(iface));

			const name = peer.description || _('Unnamed');
			const buttons = E('div', { 'class': 'right', 'style': 'margin-top:1em' }, [
				E('button', { 'class': 'btn', 'click': ui.hideModal }, [ _('Close') ])
			]);

			if (!defs.endpoint) {
				ui.showModal([ name ], [
					E('p', { 'class': 'alert-message warning' }, [ _('Set your public address under Client settings first, then open this again.') ]),
					buttons
				]);
				return;
			}

			const config = buildConfig(iface, peer, server.pub, defs);
			/* border is the white margin scanners need, counted in modules */
			const svg = E(uqr.renderSVG(config, { pixelSize: 4, border: 4, whiteColor: 'white', blackColor: 'black' }));
			svg.setAttribute('viewBox', '0 0 %s %s'.format(svg.getAttribute('width'), svg.getAttribute('height')));
			svg.setAttribute('style', 'width:100%;height:auto;display:block');

			buttons.append(' ', E('button', {
				'class': 'btn cbi-button-action important',
				'click': () => {
					const url = URL.createObjectURL(new Blob([ config ], { type: 'application/octet-stream' }));
					const a = E('a', { 'href': url, 'download': configFilename(peer.description) });
					document.body.appendChild(a);
					a.click();
					a.remove();
					URL.revokeObjectURL(url);
				}
			}, [ _('Download config') ]));

			ui.showModal([ name ], [
				isPrivateIp(defs.endpoint.replace(/:\d+$/, ''))
					? E('p', { 'class': 'alert-message warning' }, [
						_('%s is a private address, so this will not connect from outside your home. Set your public address under Client settings.').format(defs.endpoint)
					]) : '',
				E('p', [ _('Scan this in the WireGuard app, or download the config file.') ]),
				E('div', { 'class': 'wgc-qr', 'style': 'max-width:320px;margin:0 auto;background:#fff' }, [ svg ]),
				E('p', { 'style': 'text-align:center;opacity:.8' }, [ _('Connects to %s').format(defs.endpoint) ]),
				buttons
			]);
		}).catch(showError);
	},

	handleToggle(iface, pubkey, enable) {
		return this.commit(iface, () => {
			const peer = findPeer(iface, pubkey);

			if (!enable) {
				uci.set('network', peer['.name'], 'disabled', '1');
				return [ 'peer', pubkey, 'remove' ];
			}

			uci.unset('network', peer['.name'], 'disabled');

			/* peers made elsewhere may use options that only a restart applies */
			if (peer.preshared_key || peer.endpoint_host || peer.persistent_keepalive || peer.route_allowed_ips == '1')
				return null;

			return [ 'peer', pubkey, 'allowed-ips', L.toArray(peer.allowed_ips).join(',') ];
		}).catch(showError);
	},

	handleDelete(iface, pubkey) {
		const peer = findPeer(iface, pubkey);

		ui.showModal(_('Delete client'), [
			E('p', [ _('Delete "%s"? It will be disconnected and its config will stop working.').format(peer.description || _('Unnamed')) ]),
			E('div', { 'class': 'right' }, [
				E('button', { 'class': 'btn', 'click': ui.hideModal }, [ _('Cancel') ]),
				' ',
				E('button', {
					'class': 'btn cbi-button-negative important',
					'click': ui.createHandlerFn(this, () => this.commit(iface, () => {
						uci.remove('network', findPeer(iface, pubkey)['.name']);
						return [ 'peer', pubkey, 'remove' ];
					}).then(ui.hideModal).catch(showError))
				}, [ _('Delete') ])
			])
		]);
	},

	handleSettings(iface) {
		return this.getDefaults(iface).then(defs => {
			const field = (id, label, help, node) => E('div', { 'style': 'margin-bottom:1em' }, [
				E('label', { 'for': id, 'style': 'display:block;font-weight:bold;margin-bottom:.25em' }, [ label ]),
				node,
				E('div', { 'style': 'opacity:.8;margin-top:.25em' }, [ help ])
			]);
			const endpoint = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'id': 'wgc-endpoint', 'placeholder': 'vpn.example.com' });
			const dns = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'id': 'wgc-dns' });
			const extra = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'id': 'wgc-extra' });
			const route = E('select', { 'class': 'cbi-input-select', 'id': 'wgc-route' }, [
				E('option', { 'value': '0' }, [ _('All traffic') ]),
				E('option', { 'value': '1' }, [ _('Home network only') ])
			]);
			const error = E('div', { 'class': 'alert-message warning', 'style': 'display:none' });

			endpoint.value = defs.endpoint;
			dns.value = defs.dns;
			extra.value = defs.extraIps;
			route.value = defs.homeOnly ? '1' : '0';

			const save = () => {
				const ep = endpoint.value.trim();
				const servers = dns.value.split(/[\s,]+/).filter(s => s);
				const entries = extra.value.split(/[\s,]+/).filter(s => s);
				let problem = null;

				if (!/^(\[[0-9a-fA-F:]+\]|[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?)(:\d{1,5})?$/.test(ep))
					problem = _('Enter a hostname or IP address, with no https:// in front.');
				else if (servers.some(s => ipToInt(s) == null && !/^[0-9a-fA-F:]*:[0-9a-fA-F:]+$/.test(s)))
					problem = _('DNS has to be an IP address.');
				/* parseCidr checks the ranges; the pattern checks the form, since parseCidr takes "1.2.3.4/" and WireGuard refuses "01.2.3.4" */
				else if (entries.some(s => !/^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}(\/(0|[1-9]\d?))?$/.test(s) || !parseCidr(s)))
					problem = _('Extra addresses have to be IPv4 addresses or networks.');

				if (problem) {
					dom.content(error, [ problem ]);
					error.style.display = '';
					return;
				}

				return uci.changes().then(changes => {
					if (Object.keys(changes || {}).length)
						throw new Error(_('LuCI has other unsaved changes pending. Apply or revert those first (top right), then try again.'));
					/* left unset, the address follows the DDNS name or the WAN IP */
					if (ep != defs.endpoint)
						uci.set('network', iface, 'client_endpoint', ep);
					uci.set('network', iface, 'client_dns', servers.join(', '));
					uci.set('network', iface, 'client_extra_ips', entries.join(', '));
					uci.set('network', iface, 'client_home_only', route.value);
					return uci.save();
				}).then(() => callApply(0, false)).then(() => this.reload()).then(ui.hideModal).catch(showError);
			};

			ui.showModal(_('Client settings'), [
				field('wgc-endpoint', _('Public address'), _('What clients connect to: your DDNS name or public IP. Add :port only if your modem forwards a different port.'), endpoint),
				field('wgc-dns', _('DNS server'), _('Normally the router itself.'), dns),
				field('wgc-extra', _('Extra addresses'), _('Home devices to reach from networks on the same range as your home, for example 192.168.1.10 or 192.168.1.0/25.'), extra),
				field('wgc-route', _('Send through the VPN'), _('Applies the next time you scan or download a config. Devices already set up keep their old settings.'), route),
				error,
				E('div', { 'class': 'right' }, [
					E('button', { 'class': 'btn', 'click': ui.hideModal }, [ _('Cancel') ]),
					' ',
					E('button', { 'class': 'btn cbi-button-positive important', 'click': ui.createHandlerFn(this, save) }, [ _('Save') ])
				])
			]);
		}).catch(showError);
	},

	/* ---- rendering ---- */

	renderRow(iface, peer) {
		const live = (this.status[iface]?.peers || []).find(p => p.public_key == peer.public_key);
		const disabled = peer.disabled == '1';
		const handshake = +(live?.latest_handshake || 0);
		const seen = this.seen?.[iface + ' ' + peer.public_key];
		const now = performance.now();
		/* until the page has watched a client for a minute, go by its last handshake */
		const online = !disabled && (seen && now - seen.since >= ACTIVE_MS
			? seen.grew != null && now - seen.grew < ACTIVE_MS
			: handshake > 0 && (Date.now() / 1000 - handshake) < ONLINE_SECS);
		const state = disabled ? _('Disabled') : online ? _('Online') : _('Offline');
		const readonly = !L.hasViewPermission() || null;
		const btn = (label, cls, fn, off, tip) => E('button', {
			'class': 'btn ' + cls,
			'title': tip || null,
			'disabled': (off || readonly) ? '' : null,
			'click': ui.createHandlerFn(this, fn)
		}, [ label ]);

		return E('tr', { 'class': 'tr cbi-section-table-row', 'data-client': peer.description || '', 'style': disabled ? 'opacity:.6' : null }, [
			E('td', { 'class': 'td left', 'data-title': _('Client') }, [
				E('span', {
					'class': 'wgc-dot',
					'role': 'img',
					'aria-label': state,
					'title': state,
					'style': 'display:inline-block;width:.7em;height:.7em;border-radius:50%;margin-right:.5em;background:' + (online ? '#2e9e4f' : '#999')
				}),
				peer.description || E('em', [ _('Unnamed') ]),
				disabled ? E('em', [ ' (', _('disabled'), ')' ]) : ''
			]),
			E('td', { 'class': 'td left', 'data-title': _('Address') }, [ L.toArray(peer.allowed_ips).map(ip => ip.replace(/\/32$/, '')).join(', ') || '-' ]),
			E('td', { 'class': 'td left', 'data-title': _('Last handshake') }, [ disabled ? '-' : agoText(handshake) ]),
			/* counters are the router's view, so what it sent is the client's download */
			E('td', { 'class': 'td left', 'data-title': _('Down / Up') }, [ live ? '%1024.1mB / %1024.1mB'.format(+live.transfer_tx, +live.transfer_rx) : '-' ]),
			E('td', { 'class': 'td right cbi-section-actions' }, [
				E('div', { 'style': 'display:flex;gap:.25em;justify-content:flex-end;white-space:nowrap' }, [
					btn(_('QR / Config'), 'cbi-button-action', () => this.handleShow(iface, peer.public_key), !peer.private_key,
						peer.private_key ? null : _('This client\'s private key is not stored on the router')),
					btn(disabled ? _('Enable') : _('Disable'), 'cbi-button-neutral', () => this.handleToggle(iface, peer.public_key, disabled)),
					btn(_('Delete'), 'cbi-button-negative', () => this.handleDelete(iface, peer.public_key))
				])
			])
		]);
	},

	renderIface(server) {
		const iface = server['.name'];
		const peers = wgPeers(iface);
		const readonly = !L.hasViewPermission() || null;

		return E('div', { 'class': 'cbi-section' }, [
			E('h3', [ iface ]),
			this.status[iface] ? '' : E('p', { 'class': 'alert-message warning' }, [ _('This interface is not running, so clients cannot connect.') ]),
			server.listen_port ? '' : E('p', { 'class': 'alert-message warning' }, [ _('No listen port is set on this interface. Set a fixed one so clients can find it.') ]),
			E('table', { 'class': 'table cbi-section-table' }, [
				E('tr', { 'class': 'tr table-titles cbi-section-table-titles' }, [
					E('th', { 'class': 'th left' }, [ _('Client') ]),
					E('th', { 'class': 'th left' }, [ _('Address') ]),
					E('th', { 'class': 'th left' }, [ _('Last handshake') ]),
					E('th', { 'class': 'th left' }, [ _('Down / Up') ]),
					E('th', { 'class': 'th right cbi-section-actions' }, [ '' ])
				])
			].concat(peers.length
				? peers.map(p => this.renderRow(iface, p))
				: [ E('tr', { 'class': 'tr placeholder' }, [ E('td', { 'class': 'td', 'colspan': 5 }, [ E('em', [ _('No clients yet.') ]) ]) ]) ])),
			E('div', { 'style': 'margin-top:1em;display:flex;gap:.5em' }, [
				E('button', { 'class': 'btn cbi-button-add', 'disabled': readonly, 'click': ui.createHandlerFn(this, 'handleAdd', iface) }, [ _('Add client') ]),
				E('button', { 'class': 'btn cbi-button-neutral', 'disabled': readonly, 'click': ui.createHandlerFn(this, 'handleSettings', iface) }, [ _('Client settings') ])
			])
		]);
	},

	refresh() {
		const servers = wgInterfaces();

		dom.content(this.container, servers.length
			? servers.map(s => this.renderIface(s))
			: [ E('div', { 'class': 'cbi-section' }, [
				E('p', [ _('No WireGuard interface found.') ]),
				E('p', [ E('a', { 'href': L.url('admin/network/network') }, [ _('Add one under Network > Interfaces') ]), _(', then come back here.') ])
			]) ]);
	},

	render() {
		this.container = E('div');
		this.refresh();

		poll.add(() => L.resolveDefault(callStatus(), null).then(status => {
			/* keep counting even when the redraw below is skipped */
			if (status)
				this.track(status);
			/* skip a beat while a button is working, so it isn't redrawn mid-click */
			if (status && !this.container.querySelector('.spinning')) {
				this.status = status;
				this.refresh();
			}
		}), 5);

		return E('div', [ E('h2', [ _('WireGuard Clients') ]), this.container ]);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
WG_CLIENTS_EOF

# keep these files across firmware upgrades that keep settings
printf '%s\n' "$VIEW" "$MENU" "$ACL" "$KEEP" > "$KEEP" || fail "$KEEP"

reload_luci
[ -n "$NEW_PROTO" ] && echo "Reboot the router once so it picks up WireGuard."
echo "Done. Log out of LuCI, log back in, then open VPN > WireGuard Clients."
