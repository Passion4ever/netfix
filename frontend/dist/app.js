// NetFix Refined Dashboard Controller
const api = () => window.go?.main?.App;

let appInfo = { os: '', version: '', passwordless: false, supports_passwordless: false };
let updateInfo = null;
let updating = false;
let currentIPs = { direct: '', global: '' };
let busy = false;
let toastTimer = null;
let lastAutoCheckAt = 0;

const el = (id) => document.getElementById(id);

const COPY_ICON = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>`;
const CHECK_ICON = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>`;

function escapeHTML(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function showToast(msg, isError = false) {
  const t = el('toast');
  t.textContent = msg;
  t.className = `toast ${isError ? 'toast-err' : 'toast-ok'}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.add('hidden'), 3600);
}

function setBusy(state, label, silent = false) {
  busy = state;
  const icon = el('refresh-icon');
  if (icon) icon.classList.toggle('spin', state);
  if (silent) {
    // Silent background refresh only spins the refresh icon without freezing/greying out buttons
    const refBtn = el('btn-refresh');
    if (refBtn) refBtn.disabled = state;
    return;
  }
  ['btn-refresh', 'btn-fix', 'btn-flush', 'btn-panic', 'btn-auth'].forEach((id) => {
    const b = el(id);
    if (b) b.disabled = state;
  });
  if (state && label) el('status-label').textContent = label;
}

function updateAuthBadge() {
  const btn = el('btn-auth');
  if (!appInfo.supports_passwordless) {
    btn.classList.add('hidden');
    return;
  }
  btn.classList.remove('hidden');
  const dot = el('auth-dot');
  const label = el('auth-label');
  if (appInfo.passwordless) {
    dot.classList.add('on');
    label.textContent = '已免密';
  } else {
    dot.classList.remove('on');
    label.textContent = '免密';
  }
}

function openModal(title, bodyHTML, footerButtons) {
  el('modal-title').textContent = title;
  el('modal-body').innerHTML = bodyHTML;
  const footer = el('modal-footer');
  footer.innerHTML = '';
  footerButtons.forEach((btnCfg) => {
    const b = document.createElement('button');
    b.className = `btn ${btnCfg.cls || 'btn-secondary'}`;
    b.textContent = btnCfg.text;
    b.onclick = btnCfg.onClick;
    footer.appendChild(b);
  });
  el('modal-backdrop').classList.remove('hidden');
}

function closeModal() {
  if (updating) return;
  el('modal-backdrop').classList.add('hidden');
}

function setLatencyBadge(node, cls, text) {
  node.className = `badge ${cls}`;
  node.innerHTML = `<span class="badge-dot"></span>${escapeHTML(text)}`;
}

async function copyIP(text, btn) {
  if (!text) return;
  try {
    if (window.runtime?.ClipboardSetText) {
      await window.runtime.ClipboardSetText(text);
    } else if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
    }
    btn.classList.add('copied');
    btn.innerHTML = CHECK_ICON;
    showToast(`已复制 ${text}`);
    setTimeout(() => {
      btn.classList.remove('copied');
      btn.innerHTML = COPY_ICON;
    }, 1500);
  } catch (_) {
    showToast('复制失败', true);
  }
}

function renderReport(rep) {
  const c = rep.connectivity || {};
  const p = rep.proxy || {};
  const d = rep.dns || {};
  const sp = p.system_proxy || {};
  const sysProxyEnabled = sp.http_enable || sp.https_enable || sp.socks_enable || sp.auto_proxy_enable;
  const proxyActive = p.proxy_tun_detected || p.local_proxy_reachable;
  const status = rep.status || 'healthy';

  // 1. Integrated Hero Header
  const header = el('hero-header');
  header.className = `hero-header status-${status}`;

  const statusMap = {
    healthy: proxyActive ? '网络畅通' : '国内直连正常',
    degraded: '存在 DNS 隐患',
    broken: '检测到网络异常',
  };
  el('status-label').textContent = statusMap[status] || status;
  el('status-summary').textContent = rep.summary || '';

  // Highlight "一键修复" button when actionable issue exists
  const hasFixable = (rep.findings || []).some((f) => f.fix_actions && f.fix_actions.length > 0);
  const fixBtn = el('btn-fix');
  fixBtn.className = `btn ${hasFixable ? 'btn-fix-alert' : 'btn-fix-idle'}`;

  // 2. Top-Left Card: Direct China
  const directLat = el('direct-latency');
  const directIPEl = el('direct-ip');
  const directCopyBtn = el('btn-copy-direct');
  if (p.direct_china_http_ok) {
    setLatencyBadge(directLat, 'badge-ok', `${p.direct_china_http_rtt_ms}ms`);
  } else if (c.direct_china_ip_ok) {
    setLatencyBadge(directLat, 'badge-warn', `${c.direct_china_rtt_ms}ms`);
  } else {
    setLatencyBadge(directLat, 'badge-err', '断开');
  }

  if (c.direct_ip) {
    currentIPs.direct = c.direct_ip;
    directIPEl.className = 'ip-value mono';
    directIPEl.textContent = c.direct_ip;
    directCopyBtn.classList.remove('hidden');
    el('direct-loc').textContent = c.direct_location || '国内直连';
  } else {
    currentIPs.direct = '';
    directIPEl.className = 'ip-value dim';
    directIPEl.textContent = c.direct_china_ip_ok ? '已连接' : '未连接';
    directCopyBtn.classList.add('hidden');
    el('direct-loc').textContent = c.direct_china_ip_ok ? '国内直连正常' : '请检查网络或路由器';
  }

  // 3. Top-Right Card: Global Access
  const globalLat = el('global-latency');
  const globalIPEl = el('global-ip');
  const globalCopyBtn = el('btn-copy-global');
  if (p.proxy_global_http_ok) {
    setLatencyBadge(globalLat, 'badge-ok', `${p.proxy_global_http_rtt_ms}ms`);
    if (p.global_ip) {
      currentIPs.global = p.global_ip;
      globalIPEl.className = 'ip-value mono';
      globalIPEl.textContent = p.global_ip;
      globalCopyBtn.classList.remove('hidden');
      el('global-loc').textContent = p.global_location || '海外出口';
    } else {
      currentIPs.global = '';
      globalIPEl.className = 'ip-value dim';
      globalIPEl.textContent = '已连通';
      globalCopyBtn.classList.add('hidden');
      el('global-loc').textContent = '海外访问正常';
    }
  } else {
    currentIPs.global = '';
    setLatencyBadge(globalLat, 'badge-err', '不通');
    globalIPEl.className = 'ip-value dim';
    globalIPEl.textContent = '未连接';
    globalCopyBtn.classList.add('hidden');
    if (sysProxyEnabled && !p.local_proxy_reachable && !p.proxy_tun_detected) {
      el('global-loc').textContent = '代理端口无响应（僵尸代理）';
    } else if (p.proxy_tun_detected || p.local_proxy_reachable) {
      el('global-loc').textContent = '代理节点超时或不可用';
    } else {
      el('global-loc').textContent = '未开启代理或 TUN 模式';
    }
  }

  // 4. Bottom-Left Card: Proxy Status
  let proxyBadge = '<span class="badge badge-info">未开启</span>';
  if (sysProxyEnabled) {
    const portText = (p.local_proxy_endpoint || '').replace(/^https?:\/\//, '');
    proxyBadge = p.local_proxy_reachable
      ? `<span class="badge badge-ok">${escapeHTML(portText || '正常')}</span>`
      : `<span class="badge badge-err">僵尸代理</span>`;
  }
  const tunBadge = p.proxy_tun_detected
    ? '<span class="badge badge-ok">已开启</span>'
    : '<span class="badge badge-info">未开启</span>';

  el('proxy-content').innerHTML = `
    <div class="kv-row"><span class="kv-key">系统代理</span><span class="kv-val">${proxyBadge}</span></div>
    <div class="kv-row"><span class="kv-key">TUN 模式</span><span class="kv-val">${tunBadge}</span></div>
  `;

  // 5. Bottom-Right Card: DNS & Anti-Pollution
  const probes = d.probes || [];
  const nodeBroken = (rep.findings || []).some((f) => f.code === 'PROXY_NODE_BROKEN');
  let healthCls = 'badge-ok';
  let healthText = p.proxy_tun_detected ? '无污染' : (p.local_proxy_reachable ? '远程解析' : '直连正常');
  for (const pr of probes) {
    if (pr.verdict === 'fake_ip') { healthCls = 'badge-err'; healthText = 'FakeIP 残留'; break; }
    if (pr.verdict === 'cache_poisoned') { healthCls = 'badge-err'; healthText = '缓存毒化'; break; }
    if (pr.verdict === 'polluted') { healthCls = 'badge-err'; healthText = 'DNS 污染'; break; }
    if (pr.verdict === 'failed') {
      // If only foreign domain failed because the upstream VPS/node is down, don't blame local DNS
      if (nodeBroken && pr.is_foreign) continue;
      healthCls = 'badge-err';
      healthText = '解析失败';
      break;
    }
    if (pr.verdict === 'mismatch') { healthCls = 'badge-warn'; healthText = '解析异常'; }
  }
  if (healthCls === 'badge-ok' && nodeBroken) {
    healthCls = 'badge-info';
    healthText = '本地正常';
  }
  if (healthCls === 'badge-ok' && (d.plain_foreign_dns || []).length > 0) {
    healthCls = 'badge-warn';
    healthText = '存在污染隐患';
  }
  const dnsBadge = el('dns-health-badge');
  dnsBadge.className = `badge ${healthCls}`;
  dnsBadge.textContent = healthText;

  const dnsText = d.is_dhcp_dns ? '自动获取 (DHCP)' : (d.service_dns_servers || []).join(', ');
  const safetyBadge = (d.plain_foreign_dns || []).length > 0
    ? '<span class="badge badge-warn">含明文海外 DNS</span>'
    : (d.is_dhcp_dns ? '<span class="badge badge-info">默认自动</span>' : '<span class="badge badge-ok">国内纯净</span>');

  el('dns-content').innerHTML = `
    <div class="kv-row"><span class="kv-key">当前 DNS</span><span class="kv-val mono-sm">${escapeHTML(dnsText)}</span></div>
    <div class="kv-row"><span class="kv-key">配置安全</span><span class="kv-val">${safetyBadge}</span></div>
  `;
}

async function refreshMeta() {
  try {
    appInfo = await api().GetAppInfo();
    document.body.classList.toggle('os-windows', appInfo.os === 'Windows');
    updateAuthBadge();
  } catch (_) {}
}

async function runCheck(silent = false) {
  if (busy) return;
  lastAutoCheckAt = Date.now();
  setBusy(true, silent ? '' : '正在检测...', silent);
  try {
    const rep = await api().RunCheck();
    renderReport(rep);
    await refreshMeta();
  } catch (err) {
    if (!silent) showToast(`检测失败: ${err}`, true);
  } finally {
    setBusy(false, '', silent);
  }
}

function handleAuthClick() {
  if (busy) return;
  if (appInfo.passwordless) {
    openModal(
      '已开启免密',
      '<p class="muted small">刷缓存、一键修复与恢复直连均已免密。</p>',
      [
        { text: '关闭', cls: 'btn-secondary', onClick: closeModal },
        {
          text: '撤销免密',
          cls: 'btn-danger',
          onClick: async () => {
            closeModal();
            setBusy(true, '正在撤销免密...');
            try {
              const resp = await api().DisablePasswordless();
              await refreshMeta();
              showToast(resp.success ? '已撤销免密授权' : `${resp.message} ${resp.error || ''}`, !resp.success);
            } catch (err) {
              showToast(`撤销失败: ${err}`, true);
            } finally {
              setBusy(false);
            }
          },
        },
      ]
    );
    return;
  }

  openModal(
    '开启免密',
    '<p class="muted small">验证一次系统密码（支持 Touch ID），之后刷缓存与修复不再弹窗。</p>',
    [
      { text: '取消', cls: 'btn-secondary', onClick: closeModal },
      {
        text: '立即授权',
        cls: 'btn-accent',
        onClick: async () => {
          closeModal();
          setBusy(true, '等待系统授权...');
          try {
            const resp = await api().EnablePasswordless();
            await refreshMeta();
            showToast(resp.success ? '已开启免密授权' : `${resp.message} ${resp.error || ''}`, !resp.success);
          } catch (err) {
            showToast(`开启失败: ${err}`, true);
          } finally {
            setBusy(false);
          }
        },
      },
    ]
  );
}

async function handleFixClick() {
  if (busy) return;
  const defaultPolicy = 'clean';
  try {
    const steps = await api().PreviewFix(defaultPolicy, false);
    if (!steps || steps.length === 0) {
      showToast('当前配置正常，如需清理缓存请直接点「刷 DNS 缓存」。');
      return;
    }

    const itemsHTML = steps.map((s) => `
      <li class="step-item">
        <div class="step-title">${escapeHTML(s.Title)}</div>
      </li>
    `).join('');

    openModal(
      '一键修复',
      `<ul class="step-list">${itemsHTML}</ul>
       <label class="checkbox-row">
         <input type="checkbox" id="chk-fix-bounce" />
         <span>同时重启 Wi-Fi / 网卡</span>
       </label>`,
      [
        { text: '取消', cls: 'btn-secondary', onClick: closeModal },
        {
          text: '开始修复',
          cls: 'btn-accent',
          onClick: async () => {
            const bounce = el('chk-fix-bounce')?.checked || false;
            closeModal();
            setBusy(true, '正在修复...');
            try {
              const resp = await api().ApplyFix(defaultPolicy, bounce);
              if (resp.report) renderReport(resp.report);
              showToast(resp.success ? '修复完成！' : `${resp.message} ${resp.error || ''}`, !resp.success);
            } catch (err) {
              showToast(`修复失败: ${err}`, true);
            } finally {
              setBusy(false);
            }
          },
        },
      ]
    );
  } catch (err) {
    showToast(`生成修复计划失败: ${err}`, true);
  }
}

async function handleFlushClick() {
  if (busy) return;
  setBusy(true, '正在刷 DNS 缓存...');
  try {
    const resp = await api().FlushDNSCache();
    if (resp.report) renderReport(resp.report);
    showToast(resp.success ? '已刷新 DNS 缓存' : `${resp.message} ${resp.error || ''}`, !resp.success);
  } catch (err) {
    showToast(`刷缓存失败: ${err}`, true);
  } finally {
    setBusy(false);
  }
}

function handlePanicClick() {
  if (busy) return;
  openModal(
    '恢复直连',
    `<p class="muted small">关闭系统代理、恢复自动 DNS 并刷新缓存（重开代理后将自动切回防污染 DNS）。</p>
     <label class="checkbox-row">
       <input type="checkbox" id="chk-panic-stop-proxy" checked />
       <span>同时退出代理软件并关闭 TUN</span>
     </label>
     <label class="checkbox-row">
       <input type="checkbox" id="chk-panic-bounce" />
       <span>同时重启 Wi-Fi / 网卡</span>
     </label>`,
    [
      { text: '取消', cls: 'btn-secondary', onClick: closeModal },
      {
        text: '确认',
        cls: 'btn-danger',
        onClick: async () => {
          const stopProxy = el('chk-panic-stop-proxy')?.checked ?? true;
          const bounce = el('chk-panic-bounce')?.checked || false;
          closeModal();
          setBusy(true, '正在恢复直连...');
          try {
            const resp = await api().RunPanic('dhcp', bounce, stopProxy);
            if (resp.report) renderReport(resp.report);
            showToast(resp.success ? '已恢复直连' : `${resp.message} ${resp.error || ''}`, !resp.success);
          } catch (err) {
            showToast(`操作失败: ${err}`, true);
          } finally {
            setBusy(false);
          }
        },
      },
    ]
  );
}

function formatMB(bytes) {
  if (!bytes || bytes <= 0) return '';
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${Math.round(bytes / 1024)} KB`;
}

function updateModalProgress(p) {
  const wrap = el('update-progress-wrap');
  const fill = el('update-progress-fill');
  const text = el('update-progress-text');
  const pctEl = el('update-progress-pct');
  if (!wrap) return;
  wrap.classList.remove('hidden');
  const pct = Math.max(0, Math.min(100, Number(p.percent || 0)));
  if (fill) fill.style.width = `${pct}%`;
  if (text) text.textContent = p.message || '正在更新...';
  if (pctEl) pctEl.textContent = p.stage === 'downloading' ? `${pct}%` : '';
}

function handleUpdateClick() {
  if (!updateInfo?.has_update || updating) return;
  const sizeText = formatMB(updateInfo.asset_size);
  const notesLines = (updateInfo.release_notes || '')
    .split('\n')
    .map((s) => s.trim())
    .filter(Boolean);
  const notesHTML = notesLines.length
    ? `<ul class="update-notes">${notesLines.map((l) => `<li>${escapeHTML(l)}</li>`).join('')}</ul>`
    : '';

  const metaLine = `v${escapeHTML(updateInfo.current_version)} → v${escapeHTML(updateInfo.latest_version)}${sizeText ? ` · ${escapeHTML(sizeText)}` : ''}`;

  const bodyHTML = `
    <div class="update-meta mono-sm">${metaLine}</div>
    ${notesHTML}
    <div id="update-progress-wrap" class="update-progress-wrap hidden">
      <div class="progress-track"><div id="update-progress-fill" class="progress-fill"></div></div>
      <div class="progress-row">
        <span id="update-progress-text" class="muted small">准备下载...</span>
        <span id="update-progress-pct" class="mono-sm muted">0%</span>
      </div>
    </div>
    <p id="update-error-text" class="update-error small hidden"></p>
  `;

  const buttons = [];
  if (updateInfo.release_url) {
    buttons.push({
      text: '手动下载',
      cls: 'btn-secondary',
      onClick: () => {
        if (!updating) api().OpenURL(updateInfo.release_url);
      },
    });
  } else {
    buttons.push({ text: '稍后', cls: 'btn-secondary', onClick: closeModal });
  }

  if (updateInfo.can_self_update && updateInfo.download_url) {
    buttons.push({
      text: '立即更新',
      cls: 'btn-accent',
      onClick: startInAppUpdate,
    });
  }

  openModal(`更新到 v${updateInfo.latest_version}`, bodyHTML, buttons);
}

async function startInAppUpdate() {
  if (updating) return;
  updating = true;
  const closeBtn = el('modal-close');
  if (closeBtn) closeBtn.disabled = true;
  const footerBtns = el('modal-footer').querySelectorAll('button');
  footerBtns.forEach((b) => { b.disabled = true; });
  const errEl = el('update-error-text');
  if (errEl) errEl.classList.add('hidden');
  updateModalProgress({ stage: 'downloading', percent: 0, message: '正在连接下载...' });

  try {
    const res = await api().DownloadAndApplyUpdate();
    if (res?.success && res?.restarting) {
      updateModalProgress({ stage: 'restarting', percent: 100, message: res.message || '更新完成，正在重启...' });
      return;
    }
    updating = false;
    if (closeBtn) closeBtn.disabled = false;
    if (res?.success) {
      updateModalProgress({ stage: 'fallback', percent: 100, message: res.message || '已下载新版安装包' });
      const footer = el('modal-footer');
      footer.innerHTML = '';
      const doneBtn = document.createElement('button');
      doneBtn.className = 'btn btn-accent';
      doneBtn.textContent = '关闭';
      doneBtn.onclick = closeModal;
      footer.appendChild(doneBtn);
      return;
    }
    if (errEl) {
      errEl.textContent = `${res?.message || '更新失败'}${res?.error ? `（${res.error}）` : ''}`;
      errEl.classList.remove('hidden');
    }
    footerBtns.forEach((b) => { b.disabled = false; });
    const primary = el('modal-footer').querySelector('.btn-accent');
    if (primary) primary.textContent = '重试更新';
  } catch (err) {
    updating = false;
    if (closeBtn) closeBtn.disabled = false;
    if (errEl) {
      errEl.textContent = `更新失败：${err}`;
      errEl.classList.remove('hidden');
    }
    footerBtns.forEach((b) => { b.disabled = false; });
    const primary = el('modal-footer').querySelector('.btn-accent');
    if (primary) primary.textContent = '重试更新';
  }
}

async function init() {
  el('btn-refresh').onclick = () => runCheck(false);
  el('btn-fix').onclick = handleFixClick;
  el('btn-flush').onclick = handleFlushClick;
  el('btn-panic').onclick = handlePanicClick;
  el('btn-auth').onclick = handleAuthClick;
  el('btn-copy-direct').onclick = () => copyIP(currentIPs.direct, el('btn-copy-direct'));
  el('btn-copy-global').onclick = () => copyIP(currentIPs.global, el('btn-copy-global'));
  el('btn-update').onclick = handleUpdateClick;
  el('modal-close').onclick = closeModal;
  el('modal-backdrop').onclick = (e) => {
    if (e.target === el('modal-backdrop')) closeModal();
  };

  if (window.runtime?.EventsOn) {
    window.runtime.EventsOn('network:changed', () => {
      if (!busy && !updating && el('modal-backdrop').classList.contains('hidden')) {
        runCheck(true);
      }
    });
    window.runtime.EventsOn('update:progress', (p) => {
      if (p) updateModalProgress(p);
    });
  }

  await refreshMeta();
  await runCheck(false);

  // Silent background GitHub release update check
  try {
    const upd = await api().CheckUpdate();
    if (upd?.has_update && (upd.can_self_update || upd.release_url)) {
      updateInfo = upd;
      el('update-label').textContent = `v${upd.latest_version}`;
      el('btn-update').classList.remove('hidden');
    }
  } catch (_) {}
}

window.addEventListener('DOMContentLoaded', init);
