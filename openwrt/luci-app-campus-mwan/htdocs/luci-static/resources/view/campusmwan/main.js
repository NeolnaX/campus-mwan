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

return view.extend({
	_paused: false,
	_interval: 2,
	_pollFn: null,

	load: function() {
		var t0 = performance.now();
		return callStats().then(function(d) {
			return { data: d || {}, rtt: performance.now() - t0 };
		}).catch(function() {
			return { data: {}, rtt: 0 };
		});
	},

	_injectCss: function() {
		if (document.getElementById('cm-css')) return;
		var s = document.createElement('style');
		s.id = 'cm-css';
		s.textContent = [
			'.cm-wrap{--cm-bd:rgba(128,128,128,.2);--cm-bg:rgba(128,128,128,.045);font-variant-numeric:tabular-nums;}',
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
			'.cm-bar-fill{height:100%;background:linear-gradient(90deg,#10b981,#3b82f6);transition:width .3s ease;}'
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

	render: function(initial) {
		this._injectCss();
		var self = this;

		var statusPill = E('span', { 'class': 'cm-pill warn' }, [E('span', { 'class': 'cm-dot' }), E('span', {}, '加载中...')]);
		var modePill = E('span', { 'class': 'cm-pill info' }, '模式: -');
		var stickyPill = E('span', { 'class': 'cm-pill' }, '粘滞: -');
		var rttPill = E('span', { 'class': 'cm-pill info' }, 'RPC - ms');

		var switchMode = function(mode) {
			callSetMode(mode, '').then(function(r) {
				ui.addNotification(null, E('p', r && r.ok ? ('已热切换路由模式 → ' + modeLabel(mode)) : '模式切换失败'), r && r.ok ? 'info' : 'error');
				doRefresh();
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
			statusPill.lastChild.textContent = d.running ? ('eBPF clsact 在线 · ' + (d.iface || 'br-lan')) : '引擎未运行';
			modePill.textContent = '模式: ' + modeLabel(d.mode);
			stickyPill.textContent = '粘滞: ' + (d.sticky_mode || 'dst') + ' (' + (d.sticky_timeout_s || 600) + 's)';
			rttPill.textContent = 'RPC ' + (rtt > 0 ? rtt.toFixed(1) : '<1') + ' ms · 运行 ' + fmtDuration(d.uptime_s || 0);

			kHealth.v.textContent = (g.healthy_wans || 0) + ' / ' + (g.configured_wans || 0);
			kHealth.r.textContent = (g.no_wan_up || 0) > 0 ? ('无可用出口 ' + fmtNum(g.no_wan_up)) : '链路健康';
			kHealth.s.textContent = '本地/内网直通绕过 ' + fmtNum(g.bypassed_local) + ' 包';

			kRate.v.textContent = fmtRate(g.total_bps);
			kRate.r.textContent = fmtNum(g.total_pps) + ' pps';
			kRate.s.textContent = '累计 ' + fmtBytes(g.total_bytes) + ' (' + fmtNum(g.total_pkts) + ' 包)';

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
			var frag = document.createDocumentFragment();
			if (!wans.length) {
				frag.appendChild(E('div', { 'class': 'cm-card', 'style': 'opacity:.7;' }, '尚未配置启用的 WAN 接口，请在下方添加并启用。'));
			} else {
				wans.forEach(function(w) {
					var share = Math.min(100, ((Number(w.bytes) || 0) * 100) / totalBytes);
					var pill = w.up
						? E('span', { 'class': 'cm-pill ok' }, [E('span', { 'class': 'cm-dot' }), 'ONLINE'])
						: E('span', { 'class': 'cm-pill down' }, [E('span', { 'class': 'cm-dot' }), 'DOWN']);
					frag.appendChild(E('div', { 'class': 'cm-card' }, [
						E('div', { 'class': 'cm-wan-hd' }, [
							E('div', {}, [
								E('span', { 'style': 'font-size:15px;font-weight:700;margin-right:8px;' }, w.name),
								E('span', { 'class': 'cm-mono', 'style': 'opacity:.72;' }, w.dev)
							]),
							pill
						]),
						E('div', { 'class': 'cm-mono', 'style': 'font-size:18px;font-weight:700;color:#3b82f6;' },
							fmtRate(w.bps) + ' · ' + fmtNum(w.pps) + ' pps'),
						E('div', { 'class': 'cm-bar-track' }, E('div', { 'class': 'cm-bar-fill', 'style': 'width:' + share.toFixed(1) + '%' })),
						E('div', { 'class': 'cm-wan-meta cm-mono' }, [
							E('div', {}, 'RTT: ' + (Number(w.rtt_ms) || 0).toFixed(1) + ' ms'),
							E('div', {}, '丢包: ' + (Number(w.loss_pct) || 0).toFixed(1) + '% (' + (w.probe_mode || '-') + ')'),
							E('div', {}, '权重/跃点: ' + w.weight + ' / ' + w.metric),
							E('div', {}, '路由表/标记: T' + w.table_id + ' · ' + w.fwmark),
							E('div', {}, '网关: ' + (w.gateway || '自动')),
							E('div', {}, '累计: ' + fmtBytes(w.bytes) + ' (' + share.toFixed(0) + '%)'),
							E('div', {}, '粘滞命中: ' + fmtNum(w.sticky_hits)),
							E('div', {}, '切入次数: ' + fmtNum(w.failover_reroutes))
						])
					]));
				});
			}
			wanGrid.innerHTML = '';
			wanGrid.appendChild(frag);
		};

		var doRefresh = function() {
			var t0 = performance.now();
			return callStats().then(function(data) {
				updateUI(data || {}, performance.now() - t0);
			}).catch(function() {});
		};

		var dashboardNode = E('div', { 'class': 'cm-wrap' }, [
			E('div', { 'class': 'cm-hero' }, [
				E('div', {}, [
					E('div', { 'style': 'font-size:18px;font-weight:700;margin-bottom:4px;' }, 'CampusMWAN · Rust + Aya eBPF 多线策略路由'),
					E('div', { 'style': 'font-size:12.5px;opacity:.75;' }, '基于 br-lan eBPF (TCX / clsact) 的现代 mwan3 替代 · 最多支持 24 条 WAN 出口 · 仅占用 skb->mark 高 6 位 (0xFC000000)，与 ua2f-rs / campus-qos 零冲突共存。')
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
				E('div', { 'class': 'cm-ctrls' }, [statusPill, modePill, stickyPill]),
				rttPill
			]),
			E('div', { 'class': 'cm-grid' }, [kHealth.node, kRate.node, kSticky.node, kFailover.node]),
			wanGrid
		]);

		if (initial && initial.data)
			updateUI(initial.data, initial.rtt || 0);
		this._schedulePoll(doRefresh);

		var m = new form.Map('campusmwan');
		var s = m.section(form.NamedSection, 'main', '_dash');
		s.anonymous = true;
		s.render = function() { return dashboardNode; };

		s = m.section(form.NamedSection, 'main', 'main', _('全局策略与分流模式'));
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
		o = s.option(form.Flag, 'preserve_mark', _('尊重已有高 4 位 fwmark（外部工具已标记时不覆盖）')); o.default = '0'; o.rmempty = false;

		s = m.section(form.GridSection, 'interface', _('WAN 出口接口与健康探测（最多 24 条）'));
		s.addremove = true;
		s.anonymous = false;
		o = s.option(form.Flag, 'enabled', _('启用')); o.default = '1'; o.rmempty = false;
		o = s.option(form.Value, 'device', _('Linux 网卡名（留空自动解析）')); o.placeholder = 'eth1 / pppoe-wan';
		o = s.option(form.Value, 'weight', _('权重')); o.datatype = 'range(1,100)'; o.default = '1';
		o = s.option(form.Value, 'metric', _('优先级跃点')); o.datatype = 'uinteger'; o.default = '10';
		o = s.option(form.Value, 'table_id', _('路由表 ID')); o.datatype = 'range(100,65000)'; o.default = '1000';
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
