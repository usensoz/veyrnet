'use strict';
const $ = id => document.getElementById(id);
const token = location.hash.slice(1);
history.replaceState(null, '', '/');
let snapshot, loading = false, toastTimer;
const pending = new Set();

let tr = navigator.language.startsWith('tr');
const t = (en, turkish) => tr ? turkish : en;
const translations = {
  connected:'Bağlı', disconnected:'Bağlı değil', unavailable:'Erişilemiyor',
  authenticated:'Doğrulandı', stored:'Kayıtlı', rejected:'Reddedildi',
  unenrolled:'Kayıtsız', disabled:'Devre dışı', unchecked:'Kontrol edilmedi',
  reachable:'Erişilebilir', unreachable:'Erişilemiyor',
  direct:'Doğrudan', 'nat-direct':'NAT üzerinden', relay:'Aktarıcı', offline:'Çevrimdışı'
};
const label = value => tr && translations[value] || value;
const direct = p => ['direct','nat-direct'].includes(p.path);
const paths = document.querySelectorAll('[data-path]');

function localize() {
  document.documentElement.lang = $('language').value = t('en','tr');
  for (const el of document.querySelectorAll('[data-tr]')) {
    el.dataset.en ??= el.textContent;
    el.textContent = t(el.dataset.en, el.dataset.tr);
  }
  $('search').placeholder = t('Find by name, IP or ID','Ad, IP veya kimlik ara');
  $('search').setAttribute('aria-label', $('search').placeholder);
  $('filter').setAttribute('aria-label', t('Filter by path','Bağlantı yolunu filtrele'));
  $('ip').title = t('Copy mesh IP','Ağ IP’sini kopyala');
}

function notify(message) {
  $('toast').textContent = message;
  $('toast').hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => $('toast').hidden = true, 4500);
}
async function copy(ip) {
  try {
    await navigator.clipboard.writeText(ip);
    notify(t('Copied ','Kopyalandı: ') + ip);
  } catch {
    notify(t('Clipboard unavailable. IP address is ','Pano kullanılamıyor. IP adresi: ') + ip);
  }
}
async function request(path, peer) {
  const headers = {Authorization: 'Bearer ' + token};
  if (peer) headers['X-Peer'] = peer;
  const res = await fetch('/' + path, {method: 'POST', headers, signal: AbortSignal.timeout(10000)});
  if (res.status === 403) throw Error(t('Open the full private link printed by veyrnet dashboard.','veyrnet dashboard komutunun verdiği özel bağlantının tamamını aç.'));
  if (res.status === 502) throw Error(t('Check the local agent service and permissions.','Yerel servis ve erişim izinlerini kontrol et.'));
  if (!res.ok) throw Error((await res.text()).trim() || t('Agent busy. Try again shortly.','Servis meşgul. Biraz sonra tekrar dene.'));
  if (!peer) return res.json();
}
function item(tag, text, cls = '') {
  const el = document.createElement(tag);
  el.className = cls;
  el.textContent = text;
  return el;
}
function age(seconds) {
  if (!seconds) return t('Never','Henüz yok');
  const n = Math.max(0, Math.floor(Date.now()/1000 - seconds));
  if (tr) return (n < 60 ? n+' sn' : n < 3600 ? Math.floor(n/60)+' dk' : n < 86400 ? Math.floor(n/3600)+' sa' : Math.floor(n/86400)+' gün') + ' önce';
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
    notify(t('Reply from ','Yanıt alındı: ') + p.name);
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
  ip.title = $('ip').title;
  ip.id = 'ip-' + p.id;
  ip.onclick = () => copy(p.ip);
  const name = item('b',p.name);
  name.title = p.id;
  cell('',name,ip);
  const path = item('span',label(p.path),'badge '+p.path);
  cell(t('Path','Bağlantı yolu'),path,item('small',p.ice_rtt_ms ? p.ice_rtt_ms.toFixed(1)+' ms ICE' : ''));
  cell(t('Handshake','Son el sıkışma'),age(p.handshake),item('small',t('Seen ','Son görülme: ')+age(p.heartbeat).toLowerCase()));
  cell(t('Received / sent','Alınan / Gönderilen'),'↓ '+size(p.received_bytes),item('small','↑ '+size(p.sent_bytes)));
  const check = item('button',pending.has(p.id) ? t('Testing…','Deneniyor…') : 'Ping');
  check.id = 'ping-' + p.id;
  check.disabled = pending.has(p.id);
  check.setAttribute('aria-label','Ping '+p.name);
  check.onclick = () => ping(p);
  const outcome = p.probe_at ? label(p.reachability)+' · '+age(Date.parse(p.probe_at)/1000) : '';
  cell('ICMP',check,item('small',outcome));
  return grid;
}
function remaining() {
  return Math.max(0,Math.ceil(((Date.parse(snapshot?.lease_until)||0)-Date.now())/1000));
}
function render() {
  const s = snapshot || {};
  const live = remaining() > 0;
  $('node').textContent = s.node || (snapshot ? t('No device enrolled','Kayıtlı cihaz yok') : t('Agent unavailable','Servise ulaşılamıyor'));
  for (const key of ['controller','authentication','relay']) $(key).textContent = label(s[key]) || '—';
  $('ip').textContent = live && s.ip ? s.ip : t('No active IP','Etkin IP yok');
  $('ip').disabled = !(live && s.ip);
  $('ip').onclick = () => copy(s.ip);
  $('lease').textContent = live ? remaining()+t('s',' sn') : t('Inactive','Etkin değil');
  $('state').classList.toggle('live',live);
  $('state').textContent = live ? t('Lease active','Yetki etkin') : t('No active lease','Yetki etkin değil');
  const q = $('search').value.toLowerCase().trim();
  const path = $('filter').value;
  const all = live ? s.peers || [] : [];
  for (const button of paths) button.setAttribute('aria-pressed', button.dataset.path === path);
  $('total').textContent = live ? all.length : '—';
  $('direct').textContent = live ? all.filter(direct).length : '—';
  $('relayed').textContent = live ? all.filter(p => p.path === 'relay').length : '—';
  $('offline').textContent = live ? all.filter(p => p.path === 'offline').length : '—';
  const peers = all.filter(p => (!path || p.path === path || (path === 'both' && direct(p))) &&
    [p.name,p.ip,p.id].some(v => v.toLowerCase().includes(q)));
  $('count').textContent = peers.length === all.length ? all.length : peers.length+' / '+all.length;
  let empty = t('No peers match these filters.','Filtrelerle eşleşen cihaz yok.');
  if (!all.length) empty = live ? t('No authorized peers. Check the controller group rules.','Yetkili eş yok. Denetleyicide grup kurallarını kontrol et.') :
    snapshot ? t('No active lease. Run veyrnet up or check veyrnet doctor.','Yetki etkin değil. veyrnet up veya veyrnet doctor çalıştır.') : t('Waiting for local status.','Yerel servis bekleniyor.');
  const focus = document.activeElement.id;
  const message = item('div',empty,'empty');
  if (!peers.length && all.length) {
    const reset = item('button',t('Clear filters','Filtreleri temizle'));
    reset.id = 'reset';
    reset.onclick = () => {
      $('filter').value = $('search').value = '';
      $('search').focus();
      render();
    };
    message.append(reset);
  }
  $('rows').replaceChildren(...(peers.length ? peers.map(row) : [message]));
  if (focus) $(focus)?.focus({preventScroll:true});
}
async function refresh() {
  if (loading) return;
  loading = true;
  $('refresh').disabled = true;
  try {
    snapshot = await request('status');
    $('notice').textContent = snapshot.issue || '';
    $('updated').textContent = t('Updated ','Güncellendi: ')+new Date().toLocaleTimeString();
  } catch (error) {
    snapshot = null;
    $('notice').textContent = error.message;
    $('updated').textContent = t('Disconnected','Bağlantı kesildi');
  } finally {
    $('notice').hidden = !$('notice').textContent;
    $('refresh').disabled = loading = false;
    render();
  }
}
localize();
$('language').onchange = () => {
  tr = $('language').value === 'tr';
  localize();
  render();
  refresh();
};
$('help').onclick = () => $('guide').showModal();
$('close').onclick = () => $('guide').close();
for (const button of paths) button.onclick = () => {
  $('filter').value = button.dataset.path;
  render();
};
$('refresh').onclick = refresh;
$('search').oninput = $('filter').onchange = render;
setInterval(() => {
  if (remaining()) $('lease').textContent = remaining()+t('s',' sn');
  else if ($('state').classList.contains('live')) render();
},1000);
setInterval(() => { if (!document.hidden && token) refresh(); },5000);
document.addEventListener('visibilitychange', () => { if (!document.hidden) { render(); refresh(); } });
refresh();
