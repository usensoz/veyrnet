'use strict';
const $ = id => document.getElementById(id);
const token = location.hash.slice(1);
history.replaceState(null, '', '/');
let snapshot, loading = false, toastTimer;
const pending = new Set();

function notify(message) {
  $('toast').textContent = message;
  $('toast').hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => $('toast').hidden = true, 4500);
}
async function copy(ip) {
  try {
    await navigator.clipboard.writeText(ip);
    notify('Copied ' + ip);
  } catch {
    notify('Clipboard unavailable. IP address is ' + ip);
  }
}
async function request(path, peer) {
  const headers = {Authorization: 'Bearer ' + token};
  if (peer) headers['X-Peer'] = peer;
  const res = await fetch('/' + path, {method: 'POST', headers, signal: AbortSignal.timeout(10000)});
  if (res.status === 403) throw Error('Open the full private link printed by veyrnet dashboard.');
  if (!res.ok) throw Error((await res.text()).trim() || 'Agent busy. Try again shortly.');
  if (!peer) return res.json();
}
function item(tag, text, cls = '') {
  const el = document.createElement(tag);
  el.className = cls;
  el.textContent = text;
  return el;
}
function age(seconds) {
  if (!seconds) return 'Never';
  const n = Math.max(0, Math.floor(Date.now()/1000 - seconds));
  return (n < 60 ? n+'s' : n < 3600 ? Math.floor(n/60)+'m' : n < 86400 ? Math.floor(n/3600)+'h' : Math.floor(n/86400)+'d') + ' ago';
}
function size(n) {
  const i = Math.min(4, Math.floor(Math.log2(Math.max(1,n))/10));
  return (n/1024**i).toFixed(i ? 1 : 0) + ' ' + ['B','KiB','MiB','GiB','TiB'][i];
}
async function ping(p) {
  if (pending.has(p.id)) return;
  pending.add(p.id);
  render();
  try {
    await request('ping', p.id);
    notify('Reply from ' + p.name);
  } catch (error) {
    notify(error.message);
  } finally {
    pending.delete(p.id);
    render();
    refresh();
  }
}
function row(p) {
  const grid = item('div','','grid');
  function cell(label, ...children) {
    const el = item('div','');
    if (label) el.dataset.label = label;
    el.append(...children);
    grid.append(el);
  }
  const ip = item('button',p.ip,'copy');
  ip.title = 'Copy mesh IP';
  ip.id = 'ip-' + p.id;
  ip.onclick = () => copy(p.ip);
  const name = item('b',p.name);
  name.title = p.id;
  cell('',name,ip);
  const path = item('span',p.path,'badge '+p.path);
  cell('Path',path,item('small',p.ice_rtt_ms ? p.ice_rtt_ms.toFixed(1)+' ms ICE' : ''));
  cell('Handshake',age(p.handshake),item('small','Seen '+age(p.heartbeat).toLowerCase()));
  cell('Received / sent','↓ '+size(p.received_bytes),item('small','↑ '+size(p.sent_bytes)));
  const check = item('button',pending.has(p.id) ? 'Testing…' : 'Ping');
  check.id = 'ping-' + p.id;
  check.disabled = pending.has(p.id);
  check.setAttribute('aria-label','Ping '+p.name);
  check.onclick = () => ping(p);
  const outcome = p.probe_at ? p.reachability+' · '+age(Date.parse(p.probe_at)/1000) : '';
  cell('ICMP',check,item('small',outcome));
  return grid;
}
function remaining() {
  return Math.max(0,Math.ceil(((Date.parse(snapshot?.lease_until)||0)-Date.now())/1000));
}
function render() {
  const s = snapshot || {};
  const live = remaining() > 0;
  $('node').textContent = s.node || (snapshot ? 'No device enrolled' : 'Agent unavailable');
  for (const key of ['controller','authentication','relay']) $(key).textContent = s[key] || '—';
  $('ip').textContent = live && s.ip ? s.ip : 'No active IP';
  $('ip').disabled = !(live && s.ip);
  $('ip').onclick = () => copy(s.ip);
  $('lease').textContent = live ? remaining()+'s' : 'Inactive';
  const q = $('search').value.toLowerCase().trim();
  const path = $('filter').value;
  const all = live ? s.peers : [];
  $('total').textContent = live ? all.length : '—';
  $('direct').textContent = live ? all.filter(p => p.path === 'direct' || p.path === 'nat-direct').length : '—';
  $('relayed').textContent = live ? all.filter(p => p.path === 'relay').length : '—';
  $('offline').textContent = live ? all.filter(p => p.path === 'offline').length : '—';
  const peers = all.filter(p => (!path || p.path === path) &&
    [p.name,p.ip,p.id].some(v => v.toLowerCase().includes(q)));
  $('count').textContent = peers.length === all.length ? all.length : peers.length+' / '+all.length;
  let empty = 'No peers match these filters.';
  if (!all.length) empty = live ? 'No authorized peers. Check the controller group rules.' :
    snapshot ? 'No active lease. Run veyrnet up or check veyrnet doctor.' : 'Waiting for local status.';
  const focus = document.activeElement.id;
  $('rows').replaceChildren(...(peers.length ? peers.map(row) : [item('div',empty,'empty')]));
  if (focus) $(focus)?.focus({preventScroll:true});
}
async function refresh() {
  if (loading) return;
  loading = true;
  $('refresh').disabled = true;
  try {
    snapshot = await request('status');
    $('notice').textContent = snapshot.issue || '';
    $('updated').textContent = 'Updated '+new Date().toLocaleTimeString();
  } catch (error) {
    snapshot = null;
    $('notice').textContent = error.message;
    $('updated').textContent = 'Disconnected';
  } finally {
    $('notice').hidden = !$('notice').textContent;
    $('refresh').disabled = loading = false;
    render();
  }
}
$('refresh').onclick = refresh;
$('search').oninput = $('filter').onchange = render;
setInterval(() => {
  if (remaining()) $('lease').textContent = remaining()+'s';
  else if ($('lease').textContent !== 'Inactive') render();
},1000);
setInterval(() => { if (!document.hidden && token) refresh(); },5000);
document.addEventListener('visibilitychange', () => { if (!document.hidden) { render(); refresh(); } });
refresh();
