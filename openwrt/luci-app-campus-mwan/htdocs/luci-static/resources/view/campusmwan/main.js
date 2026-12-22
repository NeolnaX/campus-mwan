'use strict';
'require view';
'require form';
'require rpc';
'require ui';
'require poll';

var callStats = rpc.declare({ object: 'luci.campusmwan', method: 'stats', expect: {} });
var callSetMode = rpc.declare({
	object: 'luci.campusmwan',
	method: 'set_mode',
	params: [ 'mode', 'sticky_mode' ],
	expect: {}
});

var callMdStatus = rpc.declare({
	object: 'luci.multidial',
	method: 'status',
	expect: {}
});
var callMdSaveApply = rpc.declare({
	object: 'luci.multidial',
	method: 'save_and_apply',
	params: [
		'enabled', 'auth_proto', 'mode', 'dhcp_count', 'parent_iface',
		'mac_oui_mode', 'balance_mode', 'sticky_mode',
		'wl_preset', 'wl_login_url', 'wl_post_data', 'wl_check_url', 'wl_srun_ac_id',
		'tabs'
	],
	expect: {}
});

var MD_TABS = [
	{
		id: 'both',
		label: '同时认证（双通道）',
		hint: '每个账号自动建 1 条有线（Windows）+ 1 条无线（Android）双通道，同时认证并叠加带宽。'
	},
	{
		id: 'wired',
		label: '仅限有线',
		hint: '每个账号建立 1 条有线通道（Windows 客户端通道），认证后自动加入负载均衡。'
	},
	{
		id: 'wireless',
		label: '仅限无线',
		hint: '每个账号建立 1 条无线通道（Android 客户端通道），认证后自动加入负载均衡。'
	}
];

function fmtRate(bps) {
	bps = Number(bps) || 0;
	var mbps = (bps * 8) / 1e6;
	if (mbps >= 100) return mbps.toFixed(1) + ' Mbps';
	if (mbps >= 1) return mbps.toFixed(2) + ' Mbps';
	return ((bps * 8) / 1e3).toFixed(0) + ' Kbps';
}

function fmtBytes(b) {
	b = Number(b) || 0;
	if (b >= 1099511627776) return (b / 1099511627776).toFixed(2) + ' TB';
	if (b >= 1073741824) return (b / 1073741824).toFixed(2) + ' GB';
	if (b >= 1048576) return (b / 1048576).toFixed(1) + ' MB';
	if (b >= 1024) return (b / 1024).toFixed(0) + ' KB';
	return Math.round(b) + ' B';
}

function fmtNum(n) {
	n = Number(n) || 0;
	if (n >= 1e9) return (n / 1e9).toFixed(2) + 'B';
	if (n >= 1e6) return (n / 1e6).toFixed(2) + 'M';
	if (n >= 1e4) return (n / 1e3).toFixed(1) + 'K';
	return Math.round(n).toLocaleString();
}

function fmtDuration(sec) {
	sec = Math.max(0, Math.floor(Number(sec) || 0));
	var h = Math.floor(sec / 3600);
	var m = Math.floor((sec % 3600) / 60);
	var s = sec % 60;
	if (h > 0) return h + 'h ' + m + 'm';
	if (m > 0) return m + 'm ' + s + 's';
	return s + 's';
}

function modeLabel(m) {
	if (m === 'weighted') return '加权负载均衡';
	if (m === 'lowest_rtt') return '最低延迟动态选路';
	return '主备故障切换';
}

function normalizeMdRows(list) {
	var out = [];
	for (var i = 0; i < 10; i++) {
		var r = (list && list[i]) ? list[i] : {};
		out.push({
			idx: i + 1,
			enabled: (r.enabled === undefined) ? true : !!r.enabled,
			username: r.username || '',
			password: r.password || '',
			remark: r.remark || '',
			lines: Array.isArray(r.lines) ? r.lines : []
		});
	}
	return out;
}

function initialVisibleCount(rows) {
	var lastFilled = 0;
	for (var i = 0; i < rows.length; i++) {
		if (rows[i].username || rows[i].password || rows[i].remark) lastFilled = i + 1;
	}
	return Math.min(10, Math.max(2, lastFilled + (lastFilled >= 2 ? 1 : 0)));
}

return view.extend({
	_paused: false,
	_interval: 2,
	_pollFn: null,
	_pollTick: 0,
	_mdSaving: false,

	load: function() {
		var t0 = performance.now();
		return Promise.all([
			callStats().then(function(d) {
				return { data: d || {}, rtt: performance.now() - t0 };
			}).catch(function() {
				return { data: {}, rtt: 0 };
			}),
			callMdStatus().then(function(md) {
				return (md && typeof md === 'object' && ('tabs' in md)) ? md : null;
			}).catch(function() {
				return null;
			})
		]);
	},

	_injectCss: function() {
		if (document.getElementById('cm-css')) return;
		var s = document.createElement('style');
		s.id = 'cm-css';
		s.textContent = [
			'body.cm-md-active .cbi-page-actions{display:none!important;}',
			'.cm-wrap{--cm-bd:rgba(128,128,128,.2);--cm-bg:rgba(128,128,128,.045);--cm-bg2:rgba(128,128,128,.09);font-variant-numeric:tabular-nums;}',
			'.cm-hero{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;padding:16px 18px;border:1px solid var(--cm-bd);border-radius:12px;background:var(--cm-bg);margin-bottom:12px;}',
			'.cm-bar{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;padding:10px 14px;border:1px solid var(--cm-bd);border-radius:10px;background:var(--cm-bg);margin-bottom:14px;}',
			'.cm-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px;margin-bottom:14px;}',
			'.cm-wans{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:12px;margin-bottom:14px;}',
			'.cm-card{padding:14px 16px;border:1px solid var(--cm-bd);border-radius:12px;background:var(--cm-bg);}',
			'.cm-kpi-top{display:flex;justify-content:space-between;align-items:center;font-size:12px;opacity:.76;margin-bottom:4px;gap:6px;}',
			'.cm-kpi-v{font-size:23px;font-weight:700;line-height:1.18;letter-spacing:-.3px;}',
			'.cm-kpi-s{font-size:11.5px;opacity:.72;margin-top:6px;line-height:1.4;}',
			'.cm-pill{display:inline-flex;align-items:center;gap:6px;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:600;border:1px solid var(--cm-bd);white-space:nowrap;}',
			'.cm-pill.ok{color:#10b981;border-color:rgba(16,185,129,.35);background:rgba(16,185,129,.1);}',
			'.cm-pill.down{color:#ef4444;border-color:rgba(239,68,68,.35);background:rgba(239,68,68,.1);}',
			'.cm-pill.warn{color:#f59e0b;border-color:rgba(245,158,11,.35);background:rgba(245,158,11,.1);}',
			'.cm-pill.info{color:#3b82f6;border-color:rgba(59,130,246,.35);background:rgba(59,130,246,.1);}',
			'.cm-dot{width:7px;height:7px;border-radius:50%;background:currentColor;display:inline-block;}',
			'.cm-mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;}',
			'.cm-ctrls{display:flex;flex-wrap:wrap;gap:6px;align-items:center;}',
			'.cm-ctrls select,.cm-ctrls button{height:30px;font-size:12px;border-radius:6px;}',
			'.cm-wan-hd{display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;gap:8px;}',
			'.cm-wan-meta{display:grid;grid-template-columns:1fr 1fr;gap:6px 10px;font-size:12px;margin-top:8px;}',
			'.cm-bar-track{height:6px;border-radius:4px;background:rgba(128,128,128,.18);overflow:hidden;margin-top:8px;}',
			'.cm-bar-fill{height:100%;background:linear-gradient(90deg,#10b981,#3b82f6);transition:width .3s ease;}',
			'.cm-modebar{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;padding:6px;border:1px solid var(--cm-bd);border-radius:10px;background:var(--cm-bg);margin-bottom:14px;}',
			'.cm-modegrp{display:flex;flex-wrap:wrap;gap:6px;}',
			'.cm-modebtn{display:inline-flex;align-items:center;gap:7px;padding:8px 15px;border-radius:8px;border:1px solid transparent;background:transparent;font-size:13px;font-weight:600;cursor:pointer;color:inherit;opacity:.76;transition:all .15s ease;}',
			'.cm-modebtn:hover{opacity:1;background:var(--cm-bg2);}',
			'.cm-modebtn.active{opacity:1;background:rgba(59,130,246,.15);border-color:rgba(59,130,246,.42);color:#3b82f6;}',
			'.cm-md-banner{padding:10px 14px;border-radius:10px;border:1px solid rgba(245,158,11,.42);background:rgba(245,158,11,.08);font-size:12.5px;margin-bottom:12px;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;}',
			'.cm-md-top{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;margin-bottom:10px;}',
			'.cm-md-check{display:inline-flex;align-items:center;gap:8px;font-size:14px;cursor:pointer;}',
			'.cm-md-check input{width:17px;height:17px;margin:0;cursor:pointer;}',
			'.cm-md-sub{font-size:12.5px;opacity:.74;margin:4px 0 0;line-height:1.5;}',
			'.cm-md-advbox{margin-top:12px;padding:12px 14px;border-radius:8px;border:1px dashed var(--cm-bd);background:rgba(128,128,128,.04);display:flex;flex-wrap:wrap;align-items:center;gap:12px;font-size:12.5px;}',
			'.cm-md-advbox label{display:inline-flex;align-items:center;gap:6px;}',
			'.cm-md-advbox select,.cm-md-advbox input{height:30px;font-size:12px;padding:0 8px;border-radius:6px;}',
			'.cm-md-tabs{display:inline-flex;border:1px solid var(--cm-bd);border-radius:8px;overflow:hidden;margin:12px 0 8px;background:var(--cm-bg);}',
			'.cm-md-tab{border:none;background:transparent;padding:7px 14px;font-size:12.5px;font-weight:500;cursor:pointer;color:inherit;transition:background .15s,color .15s;}',
			'.cm-md-tab:not(:last-child){border-right:1px solid var(--cm-bd);}',
			'.cm-md-tab.active{background:#2563eb;color:#fff;font-weight:600;}',
			'.cm-md-tblwrap{border:1px solid var(--cm-bd);border-radius:10px;overflow:hidden;margin-top:8px;}',
			'.cm-md-tbl{width:100%;border-collapse:collapse;font-size:13px;}',
			'.cm-md-tbl th{padding:9px 12px;text-align:left;font-size:12px;font-weight:600;opacity:.76;border-bottom:1px solid var(--cm-bd);background:rgba(128,128,128,.05);}',
			'.cm-md-tbl td{padding:8px 12px;border-bottom:1px solid rgba(128,128,128,.13);vertical-align:middle;}',
			'.cm-md-tbl tr:last-child td{border-bottom:none;}',
			'.cm-md-idx{width:46px;text-align:center;font-weight:600;opacity:.78;}',
			'.cm-md-use{width:44px;text-align:center;}',
			'.cm-md-use input{width:16px;height:16px;margin:0;cursor:pointer;vertical-align:middle;}',
			'.cm-md-row-off{opacity:.48;}',
			'.cm-md-inp{width:100%;max-width:230px;height:32px;padding:0 10px;border:1px solid rgba(128,128,128,.3);border-radius:6px;background:transparent;color:inherit;box-sizing:border-box;}',
			'.cm-md-remark{width:100%;max-width:160px;height:32px;padding:0 9px;border:1px solid rgba(128,128,128,.28);border-radius:6px;background:transparent;color:inherit;box-sizing:border-box;font-size:12.5px;}',
			'.cm-md-pwd{display:inline-flex;align-items:center;gap:4px;width:100%;max-width:250px;}',
			'.cm-md-pwd .cm-md-inp{flex:1;max-width:none;}',
			'.cm-md-ico{height:32px;padding:0 8px;border:1px solid rgba(128,128,128,.28);border-radius:6px;background:transparent;color:inherit;cursor:pointer;font-size:12px;opacity:.75;}',
			'.cm-md-ico:hover{opacity:1;background:var(--cm-bg2);}',
			'.cm-md-linerow{display:flex;flex-wrap:wrap;align-items:center;gap:6px;margin:2px 0;font-size:12px;}',
			'.cm-md-badge{display:inline-flex;align-items:center;padding:1px 7px;border-radius:4px;font-size:11.5px;font-weight:600;border:1px solid rgba(128,128,128,.25);}',
			'.cm-md-badge.ok{color:#10b981;border-color:rgba(16,185,129,.4);background:rgba(16,185,129,.1);}',
			'.cm-md-badge.warn{color:#f59e0b;border-color:rgba(245,158,11,.4);background:rgba(245,158,11,.1);}',
			'.cm-md-badge.down{color:#ef4444;border-color:rgba(239,68,68,.38);background:rgba(239,68,68,.08);}',
			'.cm-md-foot{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;margin-top:14px;}',
			'.cm-md-foot-g{display:flex;flex-wrap:wrap;align-items:center;gap:8px;}'
		].join('\n');
		document.head.appendChild(s);
	},

	_schedulePoll: function(refreshFn) {
		if (this._pollFn) poll.remove(this._pollFn);
		var self = this;
		this._pollFn = function() {
			if (self._paused || document.hidden) return Promise.resolve();
			return refreshFn();
		};
		poll.add(this._pollFn, this._interval);
	},

	_renderMdLines: function(lines) {
		if (!lines || !lines.length)
			return E('span', { 'style': 'opacity:.42;' }, '—');
		return E('div', {}, lines.map(function(l) {
			var stateTxt, cls;
			if (l.mwan_online && l.auth_running) {
				stateTxt = '在线';
				cls = 'ok';
			} else if (l.mwan_online) {
				stateTxt = '线路在线';
				cls = 'ok';
			} else if (l.ip && l.auth_running) {
				stateTxt = '认证中';
				cls = 'warn';
			} else if (l.ip) {
				stateTxt = '已获IP';
				cls = 'warn';
			} else {
				stateTxt = '未获IP';
				cls = 'down';
			}
			var rtt = (l.mwan_online && l.rtt_ms > 0) ? (' ' + Number(l.rtt_ms).toFixed(1) + 'ms') : '';
			return E('div', { 'class': 'cm-md-linerow' }, [
				E('span', { 'style': 'opacity:.78;' }, l.role_label),
				E('span', { 'class': 'cm-mono' }, l.ip || l.dev),
				E('span', { 'class': 'cm-md-badge ' + cls }, stateTxt + rtt)
			]);
		}));
	},

	render: function(loaded) {
		this._injectCss();
		var self = this;
		var initial = (loaded && loaded[0]) ? loaded[0] : { data: {}, rtt: 0 };
		var mdInit = (loaded && loaded[1]) ? loaded[1] : null;
		var hasMd = !!mdInit;

		var statusPill = E('span', { 'class': 'cm-pill warn' }, [E('span', { 'class': 'cm-dot' }), E('span', {}, '加载中...')]);
		var modePill = E('span', { 'class': 'cm-pill info' }, '模式: -');
		var stickyPill = E('span', { 'class': 'cm-pill' }, '粘滞: -');
		var mdTopPill = E('span', { 'class': 'cm-pill ok', 'style': 'display:none;' }, [E('span', { 'class': 'cm-dot' }), E('span', {}, '单线多拨')]);
		var rttPill = E('span', { 'class': 'cm-pill info' }, 'RPC - ms');

		var curStickyMode = (initial && initial.data && initial.data.sticky_mode) ? initial.data.sticky_mode : 'dst';
		var switchMode = function(mode) {
			var nextSticky = '';
			if (mode === 'weighted' && curStickyMode !== 'flow' && curStickyMode !== 'none') {
				nextSticky = 'flow';
			}
			callSetMode(mode, nextSticky).then(function(r) {
				var extra = nextSticky ? '（已自动切换 5 元组按流粘滞以支持多线叠加）' : '';
				ui.addNotification(null, E('p', r && r.ok ? ('已热切换路由模式 → ' + modeLabel(mode) + extra) : ('模式切换失败' + (r && r.error ? ('：' + r.error) : ''))), r && r.ok ? 'info' : 'error');
				doRefresh();
			}).catch(function(err) {
				ui.addNotification(null, E('p', '模式切换调用失败：' + String(err)), 'error');
			});
		};

		var pauseBtn = E('button', {
			'class': 'cbi-button cbi-button-neutral',
			'click': function() {
				self._paused = !self._paused;
				pauseBtn.textContent = self._paused ? '继续刷新' : '暂停';
			}
		}, '暂停');

		var intSel = E('select', {
			'change': function(ev) {
				self._interval = Math.max(1, parseInt(ev.target.value, 10) || 2);
				self._schedulePoll(doRefresh);
			}
		}, [
			E('option', { 'value': '1' }, '1s 刷新'),
			E('option', { 'value': '2', 'selected': 'selected' }, '2s 刷新'),
			E('option', { 'value': '5' }, '5s 刷新')
		]);

		var mkKpi = function(title, color) {
			var v = E('div', { 'class': 'cm-kpi-v', 'style': 'color:' + color }, '0');
			var r = E('span', { 'style': 'font-size:11px;font-weight:600;opacity:.85;' }, '-');
			var s = E('div', { 'class': 'cm-kpi-s' }, '-');
			return {
				node: E('div', { 'class': 'cm-card' }, [
					E('div', { 'class': 'cm-kpi-top' }, [E('span', {}, title), r]),
					v, s
				]),
				v: v, r: r, s: s
			};
		};

		var kHealth = mkKpi('在线出口 WAN', '#10b981');
		var kRate = mkKpi('聚合策略转发速率', '#3b82f6');
		var kSticky = mkKpi('会话粘滞命中率', '#8b5cf6');
		var kFailover = mkKpi('故障自动切换 / 规则命中', '#f59e0b');
		var wanGrid = E('div', { 'class': 'cm-wans' });

		var updateUI = function(d, rtt) {
			d = d || {};
			var g = d.global || {};
			var wans = d.wans || [];
			var rules = d.rules || {};

			statusPill.className = 'cm-pill ' + (d.running ? 'ok' : 'warn');
			statusPill.lastChild.textContent = d.running ? ('eBPF 在线 · ' + (d.iface || 'br-lan')) : '引擎未运行';
			modePill.textContent = '模式: ' + modeLabel(d.mode);
			curStickyMode = d.sticky_mode || 'dst';
			stickyPill.textContent = '粘滞: ' + curStickyMode + ' (' + (d.sticky_timeout_s || 600) + 's)';
			rttPill.textContent = 'RPC ' + (rtt > 0 ? rtt.toFixed(1) : '<1') + ' ms · 运行 ' + fmtDuration(d.uptime_s || 0);

			kHealth.v.textContent = (g.healthy_wans || 0) + ' / ' + (g.configured_wans || 0);
			kHealth.r.textContent = (g.no_wan_up || 0) > 0 ? ('无可用出口 ' + fmtNum(g.no_wan_up)) : '链路健康';
			kHealth.s.textContent = '本地/内网直通绕过 ' + fmtNum(g.bypassed_local) + ' 包';

			var hasDevStats = wans.some(function(w) { return w.dev_rx_bytes !== undefined; });
			var totDevRx = 0, totDevTx = 0;
			wans.forEach(function(w) {
				totDevRx += Number(w.dev_rx_bytes) || 0;
				totDevTx += Number(w.dev_tx_bytes) || 0;
			});
			if (hasDevStats) {
				kRate.v.textContent = '↓ ' + fmtRate(g.total_dev_rx_bps);
				kRate.r.textContent = '↑ ' + fmtRate(g.total_dev_tx_bps) + ' · ' + fmtNum(g.total_pps) + ' pps';
				kRate.s.textContent = '网卡实测 ↓ ' + fmtBytes(totDevRx) + ' / ↑ ' + fmtBytes(totDevTx) + ' · eBPF ' + fmtBytes(g.total_bytes);
			} else {
				kRate.v.textContent = fmtRate(g.total_bps);
				kRate.r.textContent = fmtNum(g.total_pps) + ' pps';
				kRate.s.textContent = '累计 ' + fmtBytes(g.total_bytes) + ' (' + fmtNum(g.total_pkts) + ' 包)';
			}

			var sHit = Number(g.sticky_hits) || 0, sMiss = Number(g.sticky_misses) || 0;
			var sTot = sHit + sMiss;
			var sPct = sTot > 0 ? (sHit * 100 / sTot) : 0;
			kSticky.v.textContent = sPct.toFixed(1) + '%';
			kSticky.r.textContent = '命中 ' + fmtNum(sHit);
			kSticky.s.textContent = '新建流 ' + fmtNum(sMiss) + ' · LRU 16K 槽位';

			kFailover.v.textContent = fmtNum(g.failover_reroutes);
			kFailover.r.textContent = '规则 ' + ((rules.client_count || 0) + (rules.lpm_count || 0)) + ' 条';
			kFailover.s.textContent = '客户端命中 ' + fmtNum(g.client_hits) + ' · LPM 网段命中 ' + fmtNum(g.lpm_hits);

			var totalBytes = Math.max(1, Number(g.total_bytes) || 0);
			var totalDevRxSafe = Math.max(1, totDevRx);
			var frag = document.createDocumentFragment();
			if (!wans.length) {
				frag.appendChild(E('div', { 'class': 'cm-card', 'style': 'opacity:.7;' },
					hasMd
						? '当前暂无运行中的多线出口：可在下方直接填写校园网账号一键启动「单线多拨」，或切到「物理多 WAN」手动添加接口。'
						: '尚未配置启用的 WAN 接口，请在下方添加并启用。'));
			} else {
				wans.forEach(function(w) {
					var ebpfShare = Math.min(100, ((Number(w.bytes) || 0) * 100) / totalBytes);
					var devRx = Number(w.dev_rx_bytes) || 0;
					var devTx = Number(w.dev_tx_bytes) || 0;
					var useDevBar = (w.dev_rx_bytes !== undefined && totDevRx > 0);
					var barShare = useDevBar ? Math.min(100, (devRx * 100) / totalDevRxSafe) : ebpfShare;
					var pill = w.up
						? E('span', { 'class': 'cm-pill ok' }, [E('span', { 'class': 'cm-dot' }), 'ONLINE'])
						: E('span', { 'class': 'cm-pill down' }, [E('span', { 'class': 'cm-dot' }), 'DOWN']);
					var rateLine = (w.dev_rx_bytes !== undefined)
						? ('↓ ' + fmtRate(w.dev_rx_bps) + ' · ↑ ' + fmtRate(w.dev_tx_bps))
						: (fmtRate(w.bps) + ' · ' + fmtNum(w.pps) + ' pps');
					var metaItems = [
						E('div', {}, 'RTT: ' + (Number(w.rtt_ms) || 0).toFixed(1) + ' ms'),
						E('div', {}, '丢包: ' + (Number(w.loss_pct) || 0).toFixed(1) + '% (' + (w.probe_mode || '-') + ')'),
						E('div', {}, '权重/跃点: ' + w.weight + ' / ' + w.metric),
						E('div', {}, '路由表/标记: T' + w.table_id + ' · ' + w.fwmark),
						E('div', {}, '网关: ' + (w.gateway || '自动'))
					];
					if (w.dev_rx_bytes !== undefined) {
						metaItems.push(E('div', {}, '实测下行: ' + fmtBytes(devRx) + ' (' + barShare.toFixed(0) + '%)'));
						metaItems.push(E('div', {}, '实测上行: ' + fmtBytes(devTx)));
						metaItems.push(E('div', {}, 'eBPF 选路: ' + fmtBytes(w.bytes) + ' (' + ebpfShare.toFixed(0) + '%)'));
					} else {
						metaItems.push(E('div', {}, '累计: ' + fmtBytes(w.bytes) + ' (' + ebpfShare.toFixed(0) + '%)'));
					}
					metaItems.push(E('div', {}, '粘滞命中: ' + fmtNum(w.sticky_hits)));
					metaItems.push(E('div', {}, '切入次数: ' + fmtNum(w.failover_reroutes)));
					frag.appendChild(E('div', { 'class': 'cm-card' }, [
						E('div', { 'class': 'cm-wan-hd' }, [
							E('div', {}, [
								E('span', { 'style': 'font-size:15px;font-weight:700;margin-right:8px;' }, w.name),
								E('span', { 'class': 'cm-mono', 'style': 'opacity:.72;' }, w.dev)
							]),
							pill
						]),
						E('div', { 'class': 'cm-mono', 'style': 'font-size:17px;font-weight:700;color:#3b82f6;' }, rateLine),
						E('div', { 'class': 'cm-bar-track' }, E('div', { 'class': 'cm-bar-fill', 'style': 'width:' + barShare.toFixed(1) + '%' })),
						E('div', { 'class': 'cm-wan-meta cm-mono' }, metaItems)
					]));
				});
			}
			wanGrid.innerHTML = '';
			wanGrid.appendChild(frag);
		};

		/* === Unified Workspace Switcher: Single-Line Multi-Dial vs Physical Multi-WAN === */
		var initWans = (initial.data && Array.isArray(initial.data.wans)) ? initial.data.wans : [];
		var initHealthy = (initial.data && initial.data.global) ? (Number(initial.data.global.healthy_wans) || 0) : 0;
		var workspaceTab = 'physical';
		if (hasMd) {
			if (mdInit.enabled) {
				workspaceTab = 'multidial';
			} else if (initHealthy >= 2 && initWans.length >= 2) {
				workspaceTab = 'physical';
			} else {
				workspaceTab = 'multidial';
			}
		}

		var physNodes = [];
		var mdPanel = E('div', {});
		var physManagedBanner = E('div', { 'class': 'cm-md-banner', 'style': 'display:none;' });
		var modeBtnMd = null;
		var modeBtnPhys = null;

		var applyWorkspaceTab = function(tab) {
			workspaceTab = tab;
			document.body.classList.toggle('cm-md-active', hasMd && tab === 'multidial');
			if (modeBtnMd) modeBtnMd.className = 'cm-modebtn' + (tab === 'multidial' ? ' active' : '');
			if (modeBtnPhys) modeBtnPhys.className = 'cm-modebtn' + (tab === 'physical' ? ' active' : '');
			mdPanel.style.display = (hasMd && tab === 'multidial') ? '' : 'none';
			for (var i = 0; i < physNodes.length; i++)
				physNodes[i].style.display = (tab === 'physical') ? '' : 'none';
			if (hasMd)
				physManagedBanner.style.display = (tab === 'physical' && mdState && mdState.enabled) ? '' : 'none';
		};

		var bindPhysSection = function(sec) {
			var origRender = sec.render.bind(sec);
			sec.render = function() {
				return Promise.resolve(origRender.apply(this, arguments)).then(function(el) {
					physNodes.push(el);
					if (el && el.style)
						el.style.display = (workspaceTab === 'physical') ? '' : 'none';
					return el;
				});
			};
		};

		var mdState = null;
		var refreshMdOnly = function() { return Promise.resolve(); };
		var modeBarNode = null;

		if (hasMd) {
			mdState = {
				enabled: !!mdInit.enabled,
				auth_proto: (mdInit.auth_proto === 'weblogin' || mdInit.auth_proto === 'dhcp_only') ? mdInit.auth_proto : 'esurfing',
				mode: (mdInit.mode === 'wired' || mdInit.mode === 'wireless') ? mdInit.mode : 'both',
				dhcp_count: Math.min(10, Math.max(2, Number(mdInit.dhcp_count) || 2)),
				parent_iface: mdInit.parent_iface || 'wan',
				parent_dev: mdInit.parent_dev || 'eth1',
				mac_oui_mode: (mdInit.mac_oui_mode === 'local') ? 'local' : 'vendor',
				balance_mode: mdInit.balance_mode || 'weighted',
				sticky_mode: mdInit.sticky_mode || 'flow',
				wl_preset: mdInit.wl_preset || 'srun4k',
				wl_login_url: mdInit.wl_login_url || '',
				wl_post_data: mdInit.wl_post_data || '',
				wl_check_url: mdInit.wl_check_url || 'http://connect.rom.miui.com/generate_204',
				wl_srun_ac_id: mdInit.wl_srun_ac_id || '1',
				dhcp_lines: Array.isArray(mdInit.dhcp_lines) ? mdInit.dhcp_lines : [],
				summary: mdInit.summary || { total_lines: 0, ip_ready: 0, auth_running: 0, mwan_online: 0 },
				tabs: {
					both: normalizeMdRows(mdInit.tabs && mdInit.tabs.both),
					wired: normalizeMdRows(mdInit.tabs && mdInit.tabs.wired),
					wireless: normalizeMdRows(mdInit.tabs && mdInit.tabs.wireless)
				}
			};
			var mdActiveTab = mdState.mode;
			var mdVisible = {
				both: initialVisibleCount(mdState.tabs.both),
				wired: initialVisibleCount(mdState.tabs.wired),
				wireless: initialVisibleCount(mdState.tabs.wireless)
			};
			var mdAdvOpen = false;
			var mdStatusCells = [];
			var mdTabBtns = {};

			var mdTabDot = E('span', { 'class': 'cm-dot', 'style': 'color:#10b981;' + (mdState.enabled ? '' : 'display:none;') });
			var syncSaveBtnLabel = function() {
				if (self._mdSaving) return;
				mdSaveBtn.textContent = mdState.enabled ? '保存并应用多拨' : '保存设置（多拨未启用）';
			};

			var mdEnCb = E('input', {
				'type': 'checkbox',
				'checked': mdState.enabled ? 'checked' : null,
				'change': function(ev) {
					mdState.enabled = !!ev.target.checked;
					syncSaveBtnLabel();
				}
			});

			var mdParentInp = E('input', {
				'type': 'text',
				'class': 'cbi-input-text',
				'style': 'width:84px;',
				'value': mdState.parent_iface,
				'placeholder': 'wan',
				'input': function(ev) { mdState.parent_iface = (ev.target.value || 'wan').trim(); }
			});

			var mdBalSel = E('select', {
				'class': 'cbi-input-select',
				'change': function(ev) { mdState.balance_mode = ev.target.value; }
			}, [
				E('option', { 'value': 'weighted', 'selected': mdState.balance_mode === 'weighted' ? 'selected' : null }, '加权负载均衡'),
				E('option', { 'value': 'lowest_rtt', 'selected': mdState.balance_mode === 'lowest_rtt' ? 'selected' : null }, '最低延迟选路'),
				E('option', { 'value': 'failover', 'selected': mdState.balance_mode === 'failover' ? 'selected' : null }, '主备故障切换')
			]);

			var mdStickySel = E('select', {
				'class': 'cbi-input-select',
				'change': function(ev) { mdState.sticky_mode = ev.target.value; }
			}, [
				E('option', { 'value': 'flow', 'selected': mdState.sticky_mode === 'flow' ? 'selected' : null }, '5元组按流（最大化叠加带宽）'),
				E('option', { 'value': 'dst', 'selected': mdState.sticky_mode === 'dst' ? 'selected' : null }, '源IP+目标IP（游戏/网银防掉线）'),
				E('option', { 'value': 'src', 'selected': mdState.sticky_mode === 'src' ? 'selected' : null }, '按终端源IP')
			]);

			var mdProtoSel = E('select', {
				'class': 'cbi-input-select',
				'style': 'height:30px;font-size:12.5px;',
				'change': function(ev) {
					mdState.auth_proto = ev.target.value;
					syncProtoView();
				}
			}, [
				E('option', { 'value': 'esurfing', 'selected': mdState.auth_proto === 'esurfing' ? 'selected' : null }, '广东天翼 (ESurfingClient)'),
				E('option', { 'value': 'weblogin', 'selected': mdState.auth_proto === 'weblogin' ? 'selected' : null }, '网页认证 (深澜 Srun4K / 锐捷 / Dr.COM)'),
				E('option', { 'value': 'dhcp_only', 'selected': mdState.auth_proto === 'dhcp_only' ? 'selected' : null }, '纯 DHCP 免认证多拨')
			]);

			var mdOuiSel = E('select', {
				'class': 'cbi-input-select',
				'change': function(ev) { mdState.mac_oui_mode = ev.target.value; }
			}, [
				E('option', { 'value': 'vendor', 'selected': mdState.mac_oui_mode === 'vendor' ? 'selected' : null }, '真实大厂网卡 OUI（推荐，抗交换机检测）'),
				E('option', { 'value': 'local', 'selected': mdState.mac_oui_mode === 'local' ? 'selected' : null }, '传统本地管理 MAC (02:xx)')
			]);

			var mdWlPresetSel = E('select', {
				'class': 'cbi-input-select',
				'change': function(ev) { mdState.wl_preset = ev.target.value; }
			}, [
				E('option', { 'value': 'srun4k', 'selected': mdState.wl_preset === 'srun4k' ? 'selected' : null }, '深澜 Srun 4000/4K'),
				E('option', { 'value': 'ruijie_eportal', 'selected': mdState.wl_preset === 'ruijie_eportal' ? 'selected' : null }, '锐捷 ePortal'),
				E('option', { 'value': 'drcom_web', 'selected': mdState.wl_preset === 'drcom_web' ? 'selected' : null }, 'Dr.COM 网页版'),
				E('option', { 'value': 'srun', 'selected': mdState.wl_preset === 'srun' ? 'selected' : null }, '深澜 Srun 3000'),
				E('option', { 'value': 'wispr', 'selected': mdState.wl_preset === 'wispr' ? 'selected' : null }, 'WISPr XML'),
				E('option', { 'value': 'generic_get', 'selected': mdState.wl_preset === 'generic_get' ? 'selected' : null }, '通用 HTTP GET'),
				E('option', { 'value': 'generic_post', 'selected': mdState.wl_preset === 'generic_post' ? 'selected' : null }, '通用 HTTP POST')
			]);
			var mdWlUrlInp = E('input', {
				'type': 'text', 'class': 'cbi-input-text', 'style': 'min-width:220px;flex:1;',
				'value': mdState.wl_login_url, 'placeholder': '认证网关 URL（如 http://10.0.0.55，留空走 302 自动识别）',
				'input': function(ev) { mdState.wl_login_url = ev.target.value; }
			});
			var mdWlAcInp = E('input', {
				'type': 'text', 'class': 'cbi-input-text', 'style': 'width:62px;',
				'value': mdState.wl_srun_ac_id, 'placeholder': '1',
				'input': function(ev) { mdState.wl_srun_ac_id = ev.target.value; }
			});
			var mdWlBox = E('div', { 'class': 'cm-md-advbox', 'style': 'display:none;margin-top:10px;' }, [
				E('label', {}, ['网页协议:', mdWlPresetSel]),
				E('label', { 'style': 'flex:1;min-width:240px;' }, ['登录地址:', mdWlUrlInp]),
				E('label', {}, ['ac_id:', mdWlAcInp])
			]);

			var mdDhcpCntSel = E('select', {
				'class': 'cbi-input-select', 'style': 'height:30px;font-size:12.5px;',
				'change': function(ev) { mdState.dhcp_count = Math.min(10, Math.max(2, parseInt(ev.target.value, 10) || 2)); }
			}, [2, 3, 4, 5, 6, 8, 10].map(function(n) {
				return E('option', { 'value': String(n), 'selected': mdState.dhcp_count === n ? 'selected' : null }, n + ' 条并发虚拟线');
			}));
			var mdDhcpStatusHost = E('div', { 'style': 'margin-top:8px;' });
			var mdDhcpBox = E('div', { 'class': 'cm-md-advbox', 'style': 'display:none;margin-top:10px;flex-direction:column;align-items:stretch;' }, [
				E('div', { 'style': 'display:flex;flex-wrap:wrap;align-items:center;gap:12px;' }, [
					E('label', {}, ['并发线路数:', mdDhcpCntSel]),
					E('span', { 'style': 'opacity:.75;font-size:12px;' }, '免认证纯 DHCP 多拨：自动创建 N 个带独立大厂 MAC 的 macvlan 接口并接入 CampusMWAN 叠加带宽。')
				]),
				mdDhcpStatusHost
			]);

			var mdAdvBox = E('div', { 'class': 'cm-md-advbox', 'style': 'display:none;' }, [
				E('label', {}, ['物理父接口:', mdParentInp]),
				E('label', {}, ['虚拟 MAC:', mdOuiSel]),
				E('label', {}, ['选路策略:', mdBalSel]),
				E('label', {}, ['会话粘滞:', mdStickySel]),
				E('a', {
					'class': 'cbi-button cbi-button-neutral',
					'href': L.url('admin', 'services', 'campusauth', 'esurfingclient')
				}, '广东天翼高级配置 →')
			]);

			var mdAdvBtn = E('button', {
				'type': 'button',
				'class': 'cbi-button cbi-button-neutral',
				'click': function() {
					mdAdvOpen = !mdAdvOpen;
					mdAdvBox.style.display = mdAdvOpen ? '' : 'none';
					mdAdvBtn.textContent = mdAdvOpen ? '收起高级参数' : '⚙ 高级参数';
				}
			}, '⚙ 高级参数');

			var mdSummaryEl = E('div', { 'style': 'font-size:12.5px;opacity:.84;margin-top:8px;' });
			var mdHintEl = E('div', { 'style': 'font-size:12px;opacity:.72;margin-bottom:4px;' });
			var mdTbody = E('tbody', {});
			var mdAddBtn = E('button', {
				'type': 'button',
				'class': 'cbi-button cbi-button-neutral',
				'click': function() {
					if (mdVisible[mdActiveTab] < 10) {
						mdVisible[mdActiveTab]++;
						renderMdTable();
					}
				}
			}, '+ 添加账号');

			var updateMdSummary = function() {
				var sm = mdState.summary || {};
				var tot = Number(sm.total_lines) || 0;
				var ipOk = Number(sm.ip_ready) || 0;
				var authOk = Number(sm.auth_running) || 0;
				var mwOk = Number(sm.mwan_online) || 0;

				mdSummaryEl.textContent = mdState.enabled
					? ('共 ' + tot + ' 条虚拟线路：已获 IP ' + ipOk + ' · 认证运行 ' + authOk + ' · 负载均衡在线 ' + mwOk + '（父网卡 ' + (mdState.parent_dev || 'eth1') + '）')
					: ('当前未启用单线多拨（填写账号后勾选上方开关并点保存，将自动创建虚拟网口并接管负载均衡）');

				if (mdState.enabled) {
					mdTopPill.style.display = '';
					mdTopPill.className = 'cm-pill ' + (tot > 0 && mwOk === tot ? 'ok' : 'warn');
					mdTopPill.lastChild.textContent = '单线多拨托管中 ' + mwOk + '/' + tot;
					mdTabDot.style.display = '';
				} else {
					mdTopPill.style.display = 'none';
					mdTabDot.style.display = 'none';
				}

				physManagedBanner.innerHTML = '';
				physManagedBanner.appendChild(E('span', {},
					'提示：当前处于「单线多拨」自动托管模式（已接管 ' + tot + ' 条虚拟线路），下方 WAN 接口表会自动维护。如需改用物理多 WAN，请先在「单线多拨」中取消勾选并保存。'));
				physManagedBanner.appendChild(E('button', {
					'type': 'button',
					'class': 'cbi-button cbi-button-neutral',
					'click': function() { applyWorkspaceTab('multidial'); }
				}, '返回单线多拨'));
				physManagedBanner.style.display = (workspaceTab === 'physical' && mdState.enabled) ? '' : 'none';
			};

			var updateMdTabBadges = function() {
				for (var t = 0; t < MD_TABS.length; t++) {
					var td = MD_TABS[t];
					var btn = mdTabBtns[td.id];
					if (!btn) continue;
					var list = mdState.tabs[td.id] || [];
					var activeCnt = 0;
					for (var k = 0; k < list.length; k++) {
						if (list[k].enabled && (list[k].username || '').trim() && list[k].password) activeCnt++;
					}
					btn.textContent = activeCnt > 0 ? (td.label + ' (' + activeCnt + ')') : td.label;
				}
			};

			var renderMdTable = function() {
				var tabDef = MD_TABS[0];
				for (var t = 0; t < MD_TABS.length; t++) {
					var td = MD_TABS[t];
					if (td.id === mdActiveTab) tabDef = td;
					if (mdTabBtns[td.id])
						mdTabBtns[td.id].className = 'cm-md-tab' + (td.id === mdActiveTab ? ' active' : '');
				}
				updateMdTabBadges();
				mdHintEl.textContent = tabDef.hint;

				var rows = mdState.tabs[mdActiveTab];
				var count = mdVisible[mdActiveTab];
				mdAddBtn.style.display = (count < 10) ? '' : 'none';
				mdAddBtn.textContent = '+ 添加账号 (' + count + '/10)';

				mdStatusCells = [];
				var frag = document.createDocumentFragment();
				for (var idx = 0; idx < count; idx++) {
					(function(row, i) {
						var trEl = null;
						var useCb = E('input', {
							'type': 'checkbox',
							'checked': row.enabled ? 'checked' : null,
							'title': '勾选即参与多拨叠加',
							'change': function(ev) {
								row.enabled = !!ev.target.checked;
								if (trEl) trEl.className = row.enabled ? '' : 'cm-md-row-off';
								updateMdTabBadges();
							}
						});
						var usrInp = E('input', {
							'type': 'text',
							'class': 'cm-md-inp',
							'value': row.username,
							'placeholder': '校园网账号（留空不使用）',
							'autocomplete': 'off',
							'input': function(ev) { row.username = ev.target.value; updateMdTabBadges(); }
						});
						var pwdInp = E('input', {
							'type': 'password',
							'class': 'cm-md-inp',
							'value': row.password,
							'placeholder': '密码',
							'autocomplete': 'new-password',
							'input': function(ev) { row.password = ev.target.value; updateMdTabBadges(); }
						});
						var remInp = E('input', {
							'type': 'text',
							'class': 'cm-md-remark',
							'value': row.remark || '',
							'placeholder': '备注（区分账号）',
							'maxlength': '64',
							'input': function(ev) { row.remark = ev.target.value; }
						});
						var eyeBtn = E('button', {
							'type': 'button',
							'class': 'cm-md-ico',
							'title': '显示 / 隐藏密码',
							'click': function() {
								pwdInp.type = (pwdInp.type === 'password') ? 'text' : 'password';
								eyeBtn.textContent = (pwdInp.type === 'password') ? '显' : '隐';
							}
						}, '显');
						var clrBtn = E('button', {
							'type': 'button',
							'class': 'cm-md-ico',
							'title': '清空本行',
							'click': function() {
								row.username = '';
								row.password = '';
								row.remark = '';
								usrInp.value = '';
								pwdInp.value = '';
								remInp.value = '';
								updateMdTabBadges();
							}
						}, '×');
						var stTd = E('td', { 'style': 'min-width:190px;' }, [self._renderMdLines(row.lines)]);
						mdStatusCells[i] = stTd;

						trEl = E('tr', { 'class': row.enabled ? '' : 'cm-md-row-off' }, [
							E('td', { 'class': 'cm-md-idx' }, String(row.idx)),
							E('td', { 'class': 'cm-md-use' }, [useCb]),
							E('td', {}, [usrInp]),
							E('td', {}, [E('div', { 'class': 'cm-md-pwd' }, [pwdInp, eyeBtn])]),
							stTd,
							E('td', {}, [remInp]),
							E('td', { 'style': 'width:40px;text-align:center;' }, [clrBtn])
						]);
						frag.appendChild(trEl);
					})(rows[idx], idx);
				}
				mdTbody.innerHTML = '';
				mdTbody.appendChild(frag);
			};

			refreshMdOnly = function() {
				if (self._mdSaving) return Promise.resolve();
				return callMdStatus().then(function(cur) {
					if (!cur || !cur.tabs) return;
					mdState.summary = cur.summary || mdState.summary;
					mdState.parent_dev = cur.parent_dev || mdState.parent_dev;
					mdState.dhcp_lines = Array.isArray(cur.dhcp_lines) ? cur.dhcp_lines : [];
					updateMdSummary();
					mdDhcpStatusHost.innerHTML = '';
					mdDhcpStatusHost.appendChild(self._renderMdLines(mdState.dhcp_lines));
					['both', 'wired', 'wireless'].forEach(function(m) {
						var curRows = cur.tabs[m] || [];
						for (var i = 0; i < 10; i++) {
							var lines = (curRows[i] && Array.isArray(curRows[i].lines)) ? curRows[i].lines : [];
							mdState.tabs[m][i].lines = lines;
							if (m === mdActiveTab && mdStatusCells[i]) {
								mdStatusCells[i].innerHTML = '';
								mdStatusCells[i].appendChild(self._renderMdLines(lines));
							}
						}
					});
				}).catch(function() {});
			};

			var mdTabBar = E('div', { 'class': 'cm-md-tabs' }, MD_TABS.map(function(td) {
				var btn = E('button', {
					'type': 'button',
					'class': 'cm-md-tab' + (td.id === mdActiveTab ? ' active' : ''),
					'click': function() {
						mdActiveTab = td.id;
						mdState.mode = td.id;
						renderMdTable();
						refreshMdOnly();
					}
				}, td.label);
				mdTabBtns[td.id] = btn;
				return btn;
			}));

			var mdSaveBtn = E('button', {
				'type': 'button',
				'class': 'cbi-button cbi-button-apply',
				'click': function() {
					if (self._mdSaving) return;

					var payloadTabs = { both: [], wired: [], wireless: [] };
					var hasAnyEnabled = false;
					['both', 'wired', 'wireless'].forEach(function(m) {
						mdState.tabs[m].forEach(function(r) {
							var u = (r.username || '').trim();
							var p = r.password || '';
							var en = (r.enabled === undefined) ? true : !!r.enabled;
							var rem = (r.remark || '').trim();
							if (en && u && p) hasAnyEnabled = true;
							payloadTabs[m].push({ enabled: en, username: u, password: p, remark: rem });
						});
					});

					// Auto-enable check: skip empty account validation when pure DHCP mode is chosen
					if (mdState.enabled && mdState.auth_proto !== 'dhcp_only' && !hasAnyEnabled) {
						ui.addNotification(null, E('p', '请至少在任意选项卡勾选并填写 1 组完整的校园网账号和密码后再启用多拨（若无需认证请切换为「纯 DHCP 免认证多拨」）。'), 'warning');
						return;
					}

					self._mdSaving = true;
					mdSaveBtn.disabled = true;
					mdSaveBtn.textContent = '正在应用配置...';

					callMdSaveApply(
						mdState.enabled,
						mdState.auth_proto || 'esurfing',
						mdActiveTab,
						mdState.dhcp_count || 2,
						mdState.parent_iface || 'wan',
						mdState.mac_oui_mode || 'vendor',
						mdState.balance_mode || 'weighted',
						mdState.sticky_mode || 'flow',
						mdState.wl_preset || 'srun4k',
						mdState.wl_login_url || '',
						mdState.wl_post_data || '',
						mdState.wl_check_url || 'http://connect.rom.miui.com/generate_204',
						mdState.wl_srun_ac_id || '1',
						payloadTabs
					).then(function(res) {
						self._mdSaving = false;
						mdSaveBtn.disabled = false;
						syncSaveBtnLabel();
						if (res && res.ok) {
							var extraCg = res.cg_mode_switched ? '（已自动将 CampusGuard 从双终端分流切为单终端模式，避免冲突锁死 2 线）' : '';
							var msg = res.enabled
								? ('单线多拨已生效：自动创建 ' + (res.line_count || 0) + ' 条虚拟线路，已启动认证并接管 CampusMWAN 负载均衡。' + extraCg)
								: '已关闭单线多拨并回退为单线模式。';
							ui.addNotification(null, E('p', msg), 'info');
						} else {
							ui.addNotification(null, E('p', '应用失败：' + ((res && res.error) || '未知错误')), 'error');
						}
						doRefresh();
						window.setTimeout(doRefresh, 2500);
					}).catch(function(err) {
						self._mdSaving = false;
						mdSaveBtn.disabled = false;
						syncSaveBtnLabel();
						ui.addNotification(null, E('p', 'RPC 调用失败：' + String(err)), 'error');
					});
				}
			}, '保存并应用多拨');

			var mdAcctSection = E('div', {}, [
				mdTabBar,
				mdHintEl,
				E('div', { 'class': 'cm-md-tblwrap' }, [
					E('div', { 'style': 'overflow-x:auto;' }, [
						E('table', { 'class': 'cm-md-tbl' }, [
							E('thead', {}, E('tr', {}, [
								E('th', { 'class': 'cm-md-idx' }, '#'),
								E('th', { 'class': 'cm-md-use' }, '使用'),
								E('th', {}, '校园网账号'),
								E('th', {}, '密码'),
								E('th', {}, '当前线路状态'),
								E('th', {}, '备注'),
								E('th', { 'style': 'width:40px;text-align:center;' }, '')
							])),
							mdTbody
						])
					])
				])
			]);

			var syncProtoView = function() {
				var p = mdState.auth_proto;
				mdWlBox.style.display = (p === 'weblogin') ? '' : 'none';
				mdDhcpBox.style.display = (p === 'dhcp_only') ? '' : 'none';
				mdAcctSection.style.display = (p === 'dhcp_only') ? 'none' : '';
				mdAddBtn.style.display = (p === 'dhcp_only' || mdVisible[mdActiveTab] >= 10) ? 'none' : '';
			};

			mdPanel = E('div', { 'class': 'cm-card', 'style': 'margin-bottom:14px;' }, [
				E('div', { 'class': 'cm-md-top' }, [
					E('div', {}, [
						E('label', { 'class': 'cm-md-check' }, [
							mdEnCb,
							E('strong', {}, '启用单线多拨负载均衡（全自动托管）')
						]),
						E('p', { 'class': 'cm-md-sub' }, '三个选项卡中已勾选的账号全部同时叠加为虚拟 WAN（同时认证每账号生成 2 条：有线+无线；仅限有线/仅限无线各 1 条），支持广东天翼 / 深澜 Srun4K / 锐捷 / Dr.COM / 纯 DHCP，自动分配真实大厂 MAC 并接管上方 eBPF 负载均衡。')
					]),
					E('div', { 'class': 'cm-ctrls' }, [
						E('span', { 'style': 'font-size:12px;opacity:.75;' }, '多拨协议:'),
						mdProtoSel,
						mdAdvBtn
					])
				]),
				mdWlBox,
				mdDhcpBox,
				mdAdvBox,
				mdSummaryEl,
				mdAcctSection,
				E('div', { 'class': 'cm-md-foot' }, [
					E('div', { 'class': 'cm-md-foot-g' }, [
						mdAddBtn,
						E('a', {
							'class': 'cbi-button cbi-button-neutral',
							'href': L.url('admin', 'services', 'campusauth', 'files')
						}, '查看认证日志 →')
					]),
					E('div', { 'class': 'cm-md-foot-g' }, [
						E('button', {
							'type': 'button',
							'class': 'cbi-button cbi-button-neutral',
							'click': function() { doRefresh(); }
						}, '刷新状态'),
						mdSaveBtn
					])
				])
			]);

			modeBtnMd = E('button', {
				'type': 'button',
				'class': 'cm-modebtn' + (workspaceTab === 'multidial' ? ' active' : ''),
				'click': function() { applyWorkspaceTab('multidial'); refreshMdOnly(); }
			}, [
				mdTabDot,
				E('span', {}, '单线多拨（校园网叠加）')
			]);

			modeBtnPhys = E('button', {
				'type': 'button',
				'class': 'cm-modebtn' + (workspaceTab === 'physical' ? ' active' : ''),
				'click': function() { applyWorkspaceTab('physical'); }
			}, '物理多 WAN 与高级分流规则');

			modeBarNode = E('div', { 'class': 'cm-modebar' }, [
				E('div', { 'class': 'cm-modegrp' }, [modeBtnMd, modeBtnPhys]),
				E('span', { 'style': 'font-size:12px;opacity:.68;padding:0 6px;' },
					'单根校园网线选「单线多拨」；接多条宽带/配高级分流规则选右侧')
			]);

			syncSaveBtnLabel();
			updateMdSummary();
			renderMdTable();
			syncProtoView();
			mdDhcpStatusHost.innerHTML = '';
			mdDhcpStatusHost.appendChild(self._renderMdLines(mdState.dhcp_lines));
		}

		var doRefresh = function() {
			var t0 = performance.now();
			self._pollTick++;
			var p1 = callStats().then(function(data) {
				updateUI(data || {}, performance.now() - t0);
			}).catch(function() {});
			if (hasMd && (workspaceTab === 'multidial' || (self._pollTick % 2 === 0))) {
				return Promise.all([p1, refreshMdOnly()]);
			}
			return p1;
		};

		var dashChildren = [
			E('div', { 'class': 'cm-hero' }, [
				E('div', {}, [
					E('div', { 'style': 'font-size:18px;font-weight:700;margin-bottom:4px;' },
						hasMd ? 'CampusMWAN · 多线分流与单线多拨' : 'CampusMWAN · Rust + Aya eBPF 多线策略路由'),
					E('div', { 'style': 'font-size:12.5px;opacity:.75;' },
						'基于 br-lan eBPF (TCX / clsact) 的现代 mwan3 替代 · 最多支持 24 条 WAN 出口 · 仅占用 skb->mark 高 6 位 (0xFC000000)，与 ua2f-rs / campus-qos 零冲突共存。')
				]),
				E('div', { 'class': 'cm-ctrls' }, [
					E('button', { 'class': 'cbi-button cbi-button-apply', 'click': function() { switchMode('failover'); } }, '主备容灾'),
					E('button', { 'class': 'cbi-button cbi-button-action', 'click': function() { switchMode('weighted'); } }, '加权均衡'),
					E('button', { 'class': 'cbi-button cbi-button-positive', 'click': function() { switchMode('lowest_rtt'); } }, '最低延迟'),
					intSel,
					pauseBtn
				])
			]),
			E('div', { 'class': 'cm-bar' }, [
				E('div', { 'class': 'cm-ctrls' }, [statusPill, modePill, stickyPill, mdTopPill]),
				rttPill
			]),
			E('div', { 'class': 'cm-grid' }, [kHealth.node, kRate.node, kSticky.node, kFailover.node]),
			wanGrid
		];

		if (hasMd) {
			dashChildren.push(modeBarNode);
			dashChildren.push(mdPanel);
			dashChildren.push(physManagedBanner);
		}

		var dashboardNode = E('div', { 'class': 'cm-wrap' }, dashChildren);

		if (initial && initial.data)
			updateUI(initial.data, initial.rtt || 0);
		applyWorkspaceTab(workspaceTab);
		this._schedulePoll(doRefresh);

		var m = new form.Map('campusmwan');
		var s = m.section(form.NamedSection, 'main', '_dash');
		s.anonymous = true;
		s.render = function() { return dashboardNode; };

		s = m.section(form.NamedSection, 'main', 'main', _('全局策略与分流模式'));
		bindPhysSection(s);
		var o = s.option(form.Flag, 'enabled', _('启用 CampusMWAN eBPF 多线引擎')); o.rmempty = false;
		o = s.option(form.Value, 'iface', _('挂载 LAN 接口')); o.default = 'br-lan';
		o = s.option(form.ListValue, 'mode', _('默认选路模式'));
		o.value('failover', _('主备容灾 (按 metric 优先选择最低值健康出口)'));
		o.value('weighted', _('加权负载均衡 (按 weight 比例分配流量)'));
		o.value('lowest_rtt', _('最低延迟选路 (按实时 EWMA RTT 自动择优)'));
		o.default = 'failover';
		o = s.option(form.ListValue, 'sticky_mode', _('会话粘滞粒度'));
		o.value('dst', _('源IP + 目标IP（推荐，网银/游戏防掉线）'));
		o.value('flow', _('5元组按流粘滞（最大化多线聚合带宽）'));
		o.value('src', _('按终端源 IP 粘滞'));
		o.value('none', _('关闭粘滞'));
		o.default = 'dst';
		o = s.option(form.Value, 'sticky_timeout_s', _('粘滞超时时间 (秒)')); o.datatype = 'range(10,86400)'; o.default = '600';
		o = s.option(form.Flag, 'manage_routes', _('自动维护每出口独立路由表与 ip rule fwmark')); o.default = '1'; o.rmempty = false;
		o = s.option(form.Flag, 'flush_ct_on_fail', _('出口故障时定向清理该出口失效 conntrack')); o.default = '0'; o.rmempty = false;
		o = s.option(form.Flag, 'preserve_mark', _('尊重已有高 6 位 fwmark（外部工具已标记时不覆盖）')); o.default = '0'; o.rmempty = false;

		s = m.section(form.GridSection, 'interface', _('WAN 出口接口与健康探测（最多 24 条）'));
		bindPhysSection(s);
		s.addremove = true;
		s.anonymous = false;
		o = s.option(form.Flag, 'enabled', _('启用')); o.default = '1'; o.rmempty = false;
		o = s.option(form.Value, 'device', _('Linux 网卡名（留空自动解析）')); o.placeholder = 'eth1 / pppoe-wan';
		o = s.option(form.Value, 'weight', _('权重')); o.datatype = 'range(1,100)'; o.default = '1';
		o = s.option(form.Value, 'metric', _('优先级跃点')); o.datatype = 'uinteger'; o.placeholder = '自动递增 (10,20...)';
		o = s.option(form.Value, 'table_id', _('路由表 ID')); o.datatype = 'range(100,65000)'; o.placeholder = '留空自动分配 (1000+)';
		o = s.option(form.ListValue, 'probe_mode', _('探测协议'));
		o.value('tcp', 'TCP');
		o.value('icmp', 'ICMP');
		o.value('http', 'HTTP');
		o.value('none', '禁用');
		o.default = 'tcp';
		o = s.option(form.Value, 'targets', _('探测目标（逗号分隔）')); o.default = '223.5.5.5:53,119.29.29.29:53';
		o = s.option(form.Value, 'interval_ms', _('间隔(ms)')); o.datatype = 'range(200,60000)'; o.default = '2000';
		o = s.option(form.Value, 'down_count', _('离线次数')); o.datatype = 'range(1,20)'; o.default = '3';
		o = s.option(form.Value, 'up_count', _('恢复次数')); o.datatype = 'range(1,20)'; o.default = '2';

		s = m.section(form.GridSection, 'rule', _('客户端 / 目标网段策略规则（LPM & Per-Client）'));
		bindPhysSection(s);
		s.addremove = true;
		s.anonymous = true;
		o = s.option(form.Flag, 'enabled', _('启用')); o.default = '1'; o.rmempty = false;
		o = s.option(form.ListValue, 'type', _('匹配类型'));
		o.value('lpm', _('目标 CIDR 网段 (LPM Trie)'));
		o.value('client', _('局域网客户端源 IP'));
		o.default = 'lpm';
		o = s.option(form.Value, 'match', _('目标 CIDR 或源 IP')); o.placeholder = '10.0.0.0/8 或 192.168.1.50';
		o = s.option(form.ListValue, 'action', _('动作'));
		o.value('pin', _('指定出口 WAN'));
		o.value('mode', _('覆盖选路模式'));
		o.default = 'pin';
		o = s.option(form.Value, 'target', _('目标 WAN 名或模式')); o.placeholder = 'wan / wan2 / lowest_rtt';
		o = s.option(form.Flag, 'fallback', _('目标离线时回退全局选路')); o.default = '1'; o.rmempty = false;

		return m.render();
	}
});
