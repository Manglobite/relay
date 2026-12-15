'use strict';

const $ = id => document.getElementById(id);
const editor = $('editor');
const balancerEditor = $('balancer-editor');
const confirmation = $('confirmation');
const probe = $('probe');
const number = new Intl.NumberFormat('ru-RU', { maximumFractionDigits: 1 });
const clock = new Intl.DateTimeFormat('ru-RU', { timeStyle: 'medium' });
const address = (ip, port) => `${ip.includes(':') ? `[${ip}]` : ip}:${port}`;
let state;

function element(tag, className = '', text = '') {
  const el = document.createElement(tag);
  el.className = className;
  el.textContent = text;
  return el;
}

function message(el, text = '') {
  el.textContent = text;
  el.hidden = !text;
}

let toastTimer;
function notify(text) {
  $('toast').textContent = text;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { $('toast').textContent = ''; }, 3000);
}

// Keep controls mounted between probes: live updates must not steal keyboard focus.
let layoutKey;
function action(icon, label, onClick) {
  const button = element('button', `icon-button ${icon === 'trash' ? 'remove' : ''}`);
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  const use = document.createElementNS(svg.namespaceURI, 'use');
  use.setAttribute('href', `#${icon}`);
  svg.setAttribute('aria-hidden', 'true');
  svg.append(use);
  button.append(svg);
  button.title = label;
  button.setAttribute('aria-label', label);
  button.onclick = onClick;
  return button;
}

function buildMatrix(nodes, paths) {
  const headers = [
    element('th', '', 'Выходной узел'),
    element('th', 'type-col', 'Тип'),
    element('th', 'port-col', 'SOCKS5'),
    element('th', 'state-col', 'Маршрут'),
  ];
  for (const { via, label } of paths) {
    const th = element('th', via === '' ? 'path-col first-path' : 'path-col');
    th.title = label;
    th.append(element('span', 'relay-name', label));
    headers.push(th);
  }
  $('columns').replaceChildren(...headers, element('th', '', 'Действия'));
  $('rows').replaceChildren(...nodes.map(({ id, type, name, server, server_port, listen_port, routes }) => {
    const row = element('tr');
    const head = element('th');
    head.scope = 'row';
    head.title = name;
    head.append(element('span', 'node', name), element('span', 'endpoint', address(server, server_port)));
    row.append(head);
    const typeCell = row.insertCell();
    typeCell.className = 'node-type';
    typeCell.textContent = type === 'socks5' ? 'SOCKS5' : 'VLESS';
    const port = row.insertCell();
    port.className = 'port';
    port.append(element('code', '', listen_port));
    row.insertCell().className = 'state';
    const known = new Set((routes ?? []).map(r => r.via));
    for (const { via, label } of paths) {
      const cell = row.insertCell();
      cell.className = via === '' ? 'path first-path' : 'path';
      cell.append(element('span', 'relay-name', label));
      if (via === id || !known.has(via)) {
        cell.append(element('span', 'missing', '—'));
      } else {
        const button = element('button', 'probe');
        button.onclick = () => {
          probe.dataset.node = id;
          probe.dataset.via = via;
          showProbe();
          probe.showModal();
        };
        cell.append(button);
      }
    }
    const actions = row.insertCell();
    actions.className = 'actions';
    actions.append(action('edit', `Изменить узел ${name}`, () => openEditor(id)),
      action('trash', `Удалить узел ${name}`, () => confirmDelete(id)));
    return row;
  }));
}

function result(route) {
  if (!route?.checked_at) return 'Нет данных';
  return route.healthy ? `${number.format(route.latency_ms)} мс` : 'Ошибка';
}

function showProbe() {
  const { node, via } = probe.dataset;
  const exit = state.nodes.find(n => n.id === node);
  const relay = state.nodes.find(n => n.id === via && n.relay_enabled);
  if (!exit || (via && !relay)) return probe.close();
  const route = exit.routes.find(r => r.via === via);
  if (!route) return probe.close();
  $('probe-path').textContent = `${exit.name} · ${relay ? `через ${relay.name}` : 'напрямую'}`;
  $('probe-result').textContent = result(route);
  message($('probe-error'), route?.error);
  $('probe-time').textContent = route?.checked_at ? `Проверено: ${new Date(route.checked_at).toLocaleString('ru-RU')}` : '';
}

function renderMatrix(nodes) {
  const paths = [{ via: '', label: 'Напрямую' }];
  for (const n of nodes) if (n.relay_enabled) paths.push({ via: n.id, label: `через ${n.name}` });
  const key = JSON.stringify(nodes.map(n => [n.id, n.type, n.name, n.server, n.server_port, n.listen_port, n.relay_enabled, (n.routes ?? []).map(r => r.via)]));
  if (key !== layoutKey) {
    buildMatrix(nodes, paths);
    layoutKey = key;
    $('rows').closest('.matrix-scroll').hidden = !nodes.length;
    message($('empty'), nodes.length ? '' : 'Узлов пока нет. Добавьте первый узел для проверки маршрутов.');
  }
  nodes.forEach((node, i) => {
    const { cells } = $('rows').rows[i];
    const routes = new Map(node.routes.map(r => [r.via, r]));
    cells[3].replaceChildren(element('span', `badge ${node.status.toLowerCase()}`, node.status));
    if (node.status === 'RELAY') {
      const label = paths.find(p => p.via === node.via)?.label || `через ${node.via}`;
      const via = element('span', 'via', label);
      via.title = label;
      cells[3].append(via);
    }
    paths.forEach(({ via, label }, j) => {
      if (via === node.id) return;
      const button = cells[4 + j].lastElementChild;
      if (!button?.classList.contains('probe')) return;
      const route = routes.get(via);
      if (!route) return;
      const current = via ? node.status === 'RELAY' && node.via === via : node.status === 'DIRECT';
      const health = !route?.checked_at ? 'pending' : route.healthy ? '' : 'failed';
      button.className = `probe ${health}${current ? ' current' : ''}`;
      button.textContent = health === 'pending' ? '—' : result(route);
      button.title = `${node.name} · ${label}${current ? ' · текущий' : ''} · ${result(route)}${route?.error ? `: ${route.error}` : ''}`;
      button.setAttribute('aria-label', button.title);
    });
  });
  if (probe.open) showProbe();
}

let balancerLayoutKey;

function buildBalancers(balancers) {
  $('balancer-rows').replaceChildren(...balancers.map(({ id, name }) => {
    const row = element('tr');
    const head = element('th');
    head.scope = 'row';
    head.append(element('span', 'node', name));
    row.append(head);
    row.insertCell(); // port
    row.insertCell(); // policy
    row.insertCell().className = 'state';
    row.insertCell(); // exits
    row.insertCell(); // preferred
    row.insertCell(); // connections
    row.insertCell(); // retries / errors
    const actions = row.insertCell();
    actions.className = 'actions';
    actions.append(action('edit', `Изменить балансировочный порт ${name}`, () => openBalancerEditor(id)),
      action('trash', `Удалить балансировочный порт ${name}`, () => confirmDeleteBalancer(id)));
    return row;
  }));
}

function renderBalancers(balancers, nodes) {
  const key = JSON.stringify(balancers.map(b => [b.id, b.name, b.listen_port, b.policy]));
  if (key !== balancerLayoutKey) {
    buildBalancers(balancers);
    balancerLayoutKey = key;
    $('balancers-scroll').hidden = !balancers.length;
    message($('balancers-empty'), balancers.length ? '' : 'Балансировочных портов пока нет. Добавьте порт для автоматического выбора выхода.');
  }
  const byID = new Map(nodes.map(n => [n.id, n.name]));
  balancers.forEach((b, i) => {
    const { cells } = $('balancer-rows').rows[i];
    cells[1].replaceChildren(element('code', '', b.listen_port));
    cells[2].textContent = b.policy;
    cells[3].replaceChildren(element('span', `badge ${b.status === 'READY' ? 'ready' : 'no_route'}`, b.status));
    cells[4].textContent = b.stale_exits ? `${b.healthy_exits} (${b.stale_exits} устар.)` : String(b.healthy_exits);
    const preferred = cells[5];
    preferred.replaceChildren();
    if (b.preferred_exit) {
      const exit = byID.get(b.preferred_exit) || b.preferred_exit;
      const via = b.preferred_via ? ` через ${byID.get(b.preferred_via) || b.preferred_via}` : '';
      const note = b.policy === 'sticky-fastest' ? 'Для нового IP · ' : '';
      preferred.append(element('span', '', `${exit}${via}`), element('small', '', `${note}${number.format(b.latency_ms)} мс`));
      if (b.preferred_stale) preferred.append(element('span', 'stale-note', 'Метрики устарели'));
      preferred.title = b.preferred_checked_at ? `Проверено: ${new Date(b.preferred_checked_at).toLocaleString('ru-RU')}` : '';
    } else {
      preferred.append(element('span', 'missing', '—'));
      preferred.title = '';
    }
    cells[6].textContent = number.format(b.connections);
    cells[7].textContent = `${number.format(b.retries_total)} / ${number.format(b.failed_total)}`;
  });
}

function renderActivity(nodes, balancers, events, now) {
  const entries = [
    ...nodes.map(n => ({ name: n.name, connections: n.connections, detail: `вход ${number.format(n.connections)} · выход ${number.format(n.exit_connections ?? 0)}` })),
    ...balancers.map(b => ({ name: b.name, connections: b.connections, detail: `балансировщик · ${b.status}` })),
  ];
  const max = Math.max(1, ...entries.map(e => e.connections));
  $('connections').replaceChildren(...entries.map(({ name, connections, detail }) => {
    const item = element('li');
    const bar = element('progress');
    bar.max = max;
    bar.value = connections;
    bar.setAttribute('aria-hidden', 'true');
    const label = element('span');
    label.append(document.createTextNode(name), element('small', '', detail));
    item.title = `${name} · ${detail}`;
    item.append(label, bar, element('strong', '', number.format(connections)));
    return item;
  }));
  if (!entries.length) $('connections').append(element('li', 'empty', 'Нет активных соединений'));
  $('events').replaceChildren(...events.map(({ time, message }) => {
    const date = new Date(time);
    const day = date.toDateString() === now.toDateString() ? '' : `${date.toLocaleDateString('ru-RU')} `;
    const stamp = element('time', '', day + clock.format(date));
    stamp.dateTime = time;
    const item = element('li');
    item.append(stamp, element('span', '', message));
    return item;
  }));
  if (!events.length) $('events').append(element('li', 'empty', 'Событий пока нет'));
}

function render(snapshot) {
  const now = new Date();
  const nodes = (snapshot.nodes ?? []).map(n => ({ ...n, routes: n.routes ?? [], exit_connections: n.exit_connections ?? 0 }));
  const balancers = snapshot.balancers ?? [];
  state = { ...snapshot, nodes, balancers };
  $('host').textContent = state.listen_host;
  $('total').textContent = number.format(nodes.length);
  for (const [status, id] of Object.entries({ DIRECT: 'direct-count', RELAY: 'relay-count', NO_ROUTE: 'lost-count' })) {
    $(id).textContent = number.format(nodes.filter(n => n.status === status).length);
  }
  $('connection-count').textContent = number.format(snapshot.total_connections ?? nodes.reduce((sum, n) => sum + n.connections, 0));
  renderMatrix(nodes);
  renderBalancers(balancers, nodes);
  renderActivity(nodes, balancers, state.events ?? [], now);
  $('updated').textContent = clock.format(now);
  $('updated').dateTime = now.toISOString();
  $('add').disabled = false;
  $('add-balancer').disabled = false;
  message($('warning'));
  if (editor.open) {
    updateTrust();
    updateEditorStale();
  }
}

// The stream and each GET deliver complete snapshots. Ignore superseded reads.
let live = false;
let readId = 0;
function setLive(connected) {
  live = connected;
  $('stream').textContent = live ? 'На связи' : 'По таймеру';
  $('stream').classList.toggle('live', live);
}

async function refresh() {
  const id = ++readId;
  const previous = state;
  $('refresh-state').disabled = true;
  try {
    const response = await fetch('/api/state', { cache: 'no-store', signal: AbortSignal.timeout(10000) });
    if (!response.ok) throw new Error();
    const snapshot = await response.json();
    if (id === readId && previous === state) {
      render(snapshot);
      setLive(live);
    }
  } catch {
    if (id !== readId || previous !== state) return;
    setLive(false);
    $('stream').textContent = 'Нет связи';
    message($('warning'), `Не удалось обновить состояние. ${state ? 'Данные могут быть устаревшими. ' : ''}Повтор через 10 секунд.`);
    if (!state) message($('empty'), 'Не удалось загрузить узлы.');
  } finally {
    if (id === readId) $('refresh-state').disabled = false;
  }
}

// Import only runs on a button click. No source, secret or detour enters dashboard state.
const remoteFields = ['server', 'server_port', 'server_name', 'fingerprint', 'flow'];
const vlessRemoteFields = ['server_name', 'fingerprint', 'flow'];
const secrets = ['uuid', 'public_key', 'short_id'];
const socksCredentialFields = ['socks_username', 'socks_password'];
const tcpError = 'Поддерживается только VLESS по TCP без дополнительного транспорта.';
const tlsError = 'Требуются Reality и uTLS с отпечатком клиента.';
let outbounds = [];
let parseEpoch = 0;
let serverPortEdited = false;
let accessOpen = true;
let trustStateSignature = '';
let editorConfigSnapshot = '';
let editorConfigVersion;
const staleConfigError = 'Конфигурация узла изменена в другой вкладке или запросе. Закройте и откройте форму заново.';

function fromOutbound(out) {
  const tls = out.tls;
  if ((out.network && out.network !== 'tcp') || (out.transport && out.transport.type !== 'tcp') || out.multiplex?.enabled) {
    throw new Error(tcpError);
  }
  if (tls?.enabled !== true || tls.reality?.enabled !== true || tls.utls?.enabled !== true) throw new Error(tlsError);
  return {
    name: out.tag, server: out.server, server_port: out.server_port, server_name: tls.server_name,
    fingerprint: tls.utls.fingerprint, flow: out.flow ?? '', uuid: out.uuid,
    public_key: tls.reality.public_key, short_id: tls.reality.short_id ?? '',
  };
}

function fromURI(text) {
  let uri, name, uuid;
  try {
    uri = new URL(text);
    name = decodeURIComponent(uri.hash.slice(1));
    uuid = decodeURIComponent(uri.username);
  } catch { throw new Error('Некорректная ссылка vless://.'); }
  const p = uri.searchParams;
  if (uri.password || new Set(p.keys()).size !== p.size) throw new Error('Проверьте параметры ссылки vless://.');
  if (['type', 'network', 'transport'].some(k => p.has(k) && p.get(k) !== 'tcp') ||
      (p.get('headerType') || 'none') !== 'none' || p.get('serviceName') ||
      !['', '/'].includes(uri.pathname) || (p.get('path') && p.get('path') !== '/')) {
    throw new Error(tcpError);
  }
  if (p.get('security') !== 'reality' || !p.get('fp')) throw new Error(tlsError);
  if ((p.get('encryption') || 'none') !== 'none') throw new Error('Поддерживается только encryption=none.');
  return {
    name, server: uri.hostname.replace(/^\[|\]$/g, ''), server_port: Number(uri.port),
    server_name: p.get('sni'), fingerprint: p.get('fp'), flow: p.get('flow') || '',
    uuid, public_key: p.get('pbk'), short_id: p.get('sid') || '',
  };
}

function parseSource(text) {
  if (!text) throw new Error('Выберите файл или вставьте конфигурацию.');
  if (/^vless:\/\//i.test(text)) return fromURI(text);
  let config;
  try { config = JSON.parse(text); }
  catch { throw new Error('Ожидается корректный JSON sing-box или ссылка vless://.'); }
  if (!Array.isArray(config?.outbounds)) throw new Error('В конфигурации нет массива outbounds.');
  const list = config.outbounds.filter(o => o?.type === 'vless');
  if (!list.length) throw new Error('Среди outbounds нет выхода VLESS.');
  if (list.length === 1) return fromOutbound(list[0]);
  outbounds = list;
  $('outbound').replaceChildren(...list.map((o, i) => new Option(typeof o.tag === 'string' && o.tag || `VLESS №${i + 1}`, i)));
  const final = config.route?.final;
  $('outbound').selectedIndex = Math.max(0, list.findIndex(o => final && o.tag === final));
  $('choice').hidden = false;
  $('parse').textContent = 'Заполнить из выбранного выхода';
  $('outbound').focus();
}

function resetChoice() {
  outbounds = [];
  $('outbound').replaceChildren();
  $('choice').hidden = true;
  $('parse').textContent = 'Разобрать и заполнить';
  message($('import-error'));
}

function clearImport() {
  parseEpoch++;
  resetChoice();
  $('source').value = '';
  $('file').value = '';
  $('importer').open = false;
}

function clearSecrets() {
  for (const key of [...secrets, ...socksCredentialFields]) $(key).value = '';
}

function clearInactiveSecrets(type) {
  if (type === 'socks5') {
    for (const key of secrets) $(key).value = '';
  } else {
    for (const key of socksCredentialFields) $(key).value = '';
    $('socks_auth').value = 'none';
    $('socks_replace').checked = false;
  }
}

function applyAccess() {
  const locked = $('node-type').value === 'socks5';
  $('replace').checked = accessOpen;
  $('access').hidden = !accessOpen || locked;
  $('access').disabled = !accessOpen || locked;
  $('replace').disabled = locked;
  for (const key of secrets) $(key).disabled = !accessOpen || locked;
  if (!accessOpen) for (const key of secrets) $(key).value = '';
}

function setAccess(enabled) {
  accessOpen = enabled;
  applyAccess();
  updateTrust();
}

function checkProfile(profile) {
  if (!['', 'xtls-rprx-vision'].includes(profile.flow)) throw new Error('Flow должен быть xtls-rprx-vision или пустым.');
  if (!Number.isInteger(profile.server_port) || profile.server_port < 1 || profile.server_port > 65535) {
    throw new Error('Укажите порт сервера от 1 до 65535.');
  }
  for (const [key, label] of Object.entries({ server: 'IP сервера', server_name: 'SNI', fingerprint: 'отпечаток uTLS', uuid: 'UUID', public_key: 'публичный ключ' })) {
    if (typeof profile[key] !== 'string' || !profile[key].trim()) throw new Error(`Не указан ${label}.`);
  }
  if (typeof profile.short_id !== 'string') throw new Error('Short ID должен быть строкой.');
}

$('source').oninput = () => { $('file').value = ''; resetChoice(); };
$('file').onchange = () => { $('source').value = ''; resetChoice(); };
$('replace').onchange = () => setAccess($('replace').checked);
$('parse').onclick = async () => {
  message($('import-error'));
  const epoch = parseEpoch;
  const expectedType = $('node-type').value;
  if (expectedType !== 'vless') return;
  const file = $('file').files[0];
  $('parse').disabled = true;
  try {
    let profile;
    if (outbounds.length) {
      profile = fromOutbound(outbounds[$('outbound').selectedIndex]);
    } else {
      const text = file ? await file.text().catch(() => { throw new Error('Не удалось прочитать файл.'); }) : $('source').value;
      if (epoch !== parseEpoch || !editor.open || $('node-type').value !== 'vless' || (file && file !== $('file').files[0])) return;
      profile = parseSource(text.trim());
      if (!profile) return;
    }
    if (epoch !== parseEpoch || !editor.open || $('node-type').value !== 'vless') return;
    checkProfile(profile);
    if (!$('name').value.trim()) $('name').value = typeof profile.name === 'string' && profile.name.trim() || profile.server;
    setAccess(true);
    for (const key of [...remoteFields, ...secrets]) $(key).value = profile[key];
    serverPortEdited = true;
    updateTrust();
    clearImport();
    message($('form-error'));
    message($('import-note'), 'Поля и параметры доступа заполнены. Проверьте имя и порт SOCKS5 на Relay перед сохранением.');
    $('name').focus();
  } catch (error) {
    message($('import-error'), error.message);
  } finally {
    $('parse').disabled = false;
  }
};

function portUsed(port, kind, id) {
  const numberPort = Number(port);
  return state.nodes.some(n => !(kind === 'node' && n.id === id) && n.listen_port === numberPort) ||
    (state.balancers ?? []).some(b => !(kind === 'balancer' && b.id === id) && b.listen_port === numberPort);
}

function nextFreePort(port = 29080) {
  while (portUsed(port, '', '')) port++;
  return port;
}

function validSocksCredential(value) {
  const length = new TextEncoder().encode(value).length;
  return length >= 1 && length <= 255;
}

function sameRemoteInput(node) {
  return !!node && node.server === $('server').value.trim() && node.server_port === $('server_port').valueAsNumber;
}

function updateSocksAccess() {
  const isSocks = $('node-type').value === 'socks5';
  $('socks_auth').disabled = !isSocks;
  if (!isSocks) {
    $('socks-creds').hidden = true;
    $('socks-saved').hidden = true;
    $('socks-replace-label').hidden = true;
    $('socks-clear-hint').hidden = true;
    $('socks_replace').disabled = true;
    for (const key of socksCredentialFields) {
      $(key).disabled = true;
      $(key).required = false;
    }
    return;
  }
  $('socks_replace').disabled = false;
  const node = editor.dataset.id ? state.nodes.find(n => n.id === editor.dataset.id) : null;
  const passwordMode = $('socks_auth').value === 'password';
  const canReuse = !!node && node.type === 'socks5' && node.socks_auth === 'password' && sameRemoteInput(node);
  if (!passwordMode) $('socks_replace').checked = false;
  const saved = passwordMode && canReuse && !$('socks_replace').checked;
  $('socks-saved').hidden = !saved;
  $('socks-replace-label').hidden = !(passwordMode && canReuse);
  $('socks-clear-hint').hidden = !(!passwordMode && !!node && node.type === 'socks5' && node.socks_auth === 'password');
  const showCreds = passwordMode && !saved;
  $('socks-creds').hidden = !showCreds;
  for (const key of socksCredentialFields) {
    $(key).disabled = !showCreds;
    $(key).required = showCreds;
    if (!showCreds) $(key).value = '';
  }
}

function nodeConfigSnapshot(node) {
  if (!node) return '';
  return JSON.stringify({
    type: node.type || 'vless',
    name: node.name ?? '',
    listen_port: node.listen_port ?? null,
    relay_enabled: !!node.relay_enabled,
    server: node.server ?? '',
    server_port: node.server_port ?? null,
    socks_auth: node.socks_auth ?? '',
    server_name: node.server_name ?? '',
    fingerprint: node.fingerprint ?? '',
    flow: node.flow ?? '',
    config_version: node.config_version ?? null,
  });
}

function isEditorStale() {
  if (!editor.dataset.id) return false;
  const node = state?.nodes?.find(n => n.id === editor.dataset.id);
  return !node || nodeConfigSnapshot(node) !== editorConfigSnapshot;
}

function updateEditorStale() {
  if (!editor.open) return false;
  const stale = isEditorStale();
  message($('stale-note'), stale ? staleConfigError : '');
  return stale;
}

function updateTrust() {
  const stateSignature = JSON.stringify((state?.nodes ?? []).map(n => [
    n.id, n.name, n.type || 'vless', !!n.relay_enabled, n.socks_auth || '', n.server, n.server_port, n.config_version ?? null,
  ]));
  const formSignature = JSON.stringify([
    $('node-type').value, $('relay_enabled').checked, $('server').value.trim(),
    $('server_port').valueAsNumber, $('socks_auth').value,
  ]);
  const signature = `${stateSignature}|${formSignature}`;
  if (signature !== trustStateSignature) {
    trustStateSignature = signature;
    if (editor.open) $('trust-confirm').checked = false;
  }
  const type = $('node-type').value;
  const original = editor.dataset.id ? state.nodes.find(n => n.id === editor.dataset.id) : null;
  const isNew = !original;
  const relayChecked = $('relay_enabled').checked;
  const server = $('server').value.trim();
  const serverPort = $('server_port').valueAsNumber;
  const relayAction = relayChecked && (isNew || !original.relay_enabled || original.server !== server || original.server_port !== serverPort);
  const socksPassword = type === 'socks5' && $('socks_auth').value === 'password';
  const relays = (state?.nodes ?? []).filter(n => n.relay_enabled && n.id !== original?.id);
  const socksExits = (state?.nodes ?? []).filter(n => (n.type || 'vless') === 'socks5' && n.id !== original?.id);
  const show = type === 'socks5' || relayAction || (relayChecked && socksExits.length > 0);
  const requireConfirm = socksPassword || (relayAction && socksExits.length > 0);
  $('trust-box').hidden = !show;
  $('trust-relays').hidden = !socksPassword;
  if (socksPassword) {
    $('trust-relays').textContent = relays.length
      ? `Разрешённые релеи для этого узла: ${relays.map(n => n.name).join(', ')}.`
      : 'Разрешённые релеи для этого узла сейчас не настроены.';
  }
  const showExits = relayAction && socksExits.length > 0;
  $('trust-exits').hidden = !showExits;
  if (showExits) {
    $('trust-exits').textContent = `Релей сможет видеть трафик и реквизиты настроенных SOCKS5-выходов: ${socksExits.map(n => n.name).join(', ')}.`;
  }
  $('trust-confirm-label').hidden = !requireConfirm;
  $('trust-confirm').disabled = !requireConfirm;
  if (!requireConfirm) $('trust-confirm').checked = false;
  editor.dataset.trustRequired = requireConfirm ? '1' : '';
  return requireConfirm;
}

function updateEditorVariant() {
  const isSocks = $('node-type').value === 'socks5';
  $('vless-section').hidden = isSocks;
  $('socks-section').hidden = !isSocks;
  $('importer').hidden = isSocks;
  for (const id of ['file', 'source', 'outbound', 'parse']) $(id).disabled = isSocks;
  if (isSocks) $('importer').open = false;
  for (const key of vlessRemoteFields) {
    $(key).disabled = isSocks;
    $(key).required = !isSocks;
  }
  applyAccess();
  updateSocksAccess();
  updateTrust();
}

function openEditor(id = '') {
  const node = state.nodes.find(n => n.id === id);
  const form = editor.querySelector('form');
  editor.dataset.id = id;
  editor.dataset.trustRequired = '';
  editorConfigSnapshot = node ? nodeConfigSnapshot(node) : '';
  editorConfigVersion = node ? node.config_version : undefined;
  message($('stale-note'));
  parseEpoch++;
  form.reset();
  clearImport();
  clearSecrets();
  message($('form-error'));
  message($('import-note'));
  $('trust-confirm').checked = false;
  $('trust-box').hidden = true;
  $('socks_replace').checked = false;
  $('form-title').textContent = node ? 'Изменить узел' : 'Добавить узел';
  $('save').textContent = node ? 'Сохранить' : 'Добавить узел';
  $('node-type').disabled = !!node;
  $('node-type').value = node ? (node.type || 'vless') : 'vless';
  serverPortEdited = !!node;
  if (node) {
    $('name').value = node.name;
    $('listen_port').value = node.listen_port;
    $('server').value = node.server;
    $('server_port').value = node.server_port;
    $('relay_enabled').checked = node.relay_enabled;
    if ((node.type || 'vless') === 'vless') {
      for (const key of vlessRemoteFields) $(key).value = node[key] ?? '';
      $('replace-label').hidden = false;
      $('clear-hint').hidden = false;
      accessOpen = false;
      setAccess(false);
    } else {
      $('socks_auth').value = node.socks_auth || 'none';
      $('replace-label').hidden = true;
      $('clear-hint').hidden = true;
    }
  } else {
    $('listen_port').value = nextFreePort();
    $('relay_enabled').checked = true;
    $('replace-label').hidden = true;
    $('clear-hint').hidden = true;
    accessOpen = true;
    setAccess(true);
  }
  updateEditorVariant();
  editor.showModal();
}

function confirmDelete(id) {
  const node = state.nodes.find(n => n.id === id);
  confirmation.dataset.id = id;
  confirmation.dataset.kind = 'node';
  $('delete-title').textContent = 'Удалить узел?';
  $('delete-text').textContent = `Узел «${node.name}» и его порт SOCKS5 ${node.listen_port} станут недоступны. Это действие нельзя отменить.`;
  confirmation.showModal();
}

function updateBalancerHint() {
  const port = $('balancer-listen-port').valueAsNumber;
  if (!state || !Number.isInteger(port) || port < 1024 || port > 65535) {
    $('balancer-hint').textContent = '';
  } else {
    $('balancer-hint').textContent = `Клиент: socks5h://${address(state.listen_host, port)}`;
  }
  $('balancer-policy-hint').textContent = $('balancer-policy').value === 'sticky-fastest'
    ? 'Первый запрос выбирает лучший DIRECT. Выход меняется только при отказе. Привязки сбрасываются при перезапуске.'
    : 'Fastest выбирает лучший по метрикам выход и не распределяет нагрузку между узлами.';
}

function openBalancerEditor(id = '') {
  const balancer = (state.balancers ?? []).find(b => b.id === id);
  balancerEditor.dataset.id = id;
  $('balancer-form-title').textContent = balancer ? 'Изменить балансировочный порт' : 'Добавить балансировочный порт';
  balancerEditor.querySelector('[type=submit]').textContent = balancer ? 'Сохранить' : 'Добавить порт';
  if (balancer) {
    $('balancer-name').value = balancer.name;
    $('balancer-listen-port').value = balancer.listen_port;
    $('balancer-policy').value = balancer.policy;
  } else {
    $('balancer-name').value = '';
    $('balancer-listen-port').value = nextFreePort();
    $('balancer-policy').value = 'fastest';
  }
  updateBalancerHint();
  balancerEditor.showModal();
}

function confirmDeleteBalancer(id) {
  const balancer = (state.balancers ?? []).find(b => b.id === id);
  confirmation.dataset.id = id;
  confirmation.dataset.kind = 'balancer';
  $('delete-title').textContent = 'Удалить балансировочный порт?';
  $('delete-text').textContent = `Балансировочный порт «${balancer.name}» (SOCKS5 ${balancer.listen_port}) перестанет принимать новые подключения. Уже установленные соединения могут завершиться.`;
  confirmation.showModal();
}

function balancerPayload() {
  const data = {
    name: $('balancer-name').value.trim(),
    listen_port: $('balancer-listen-port').valueAsNumber,
    policy: $('balancer-policy').value,
  };
  if (!data.name) {
    $('balancer-name').focus();
    throw new Error('Укажите имя балансировщика.');
  }
  if (!Number.isInteger(data.listen_port) || data.listen_port < 1024 || data.listen_port > 65535) {
    $('balancer-listen-port').focus();
    throw new Error('Укажите порт SOCKS5 от 1024 до 65535.');
  }
  if (portUsed(data.listen_port, 'balancer', balancerEditor.dataset.id)) {
    $('balancer-listen-port').focus();
    throw new Error('Этот порт SOCKS5 уже используется узлом или другим балансировщиком.');
  }
  return data;
}

function payload() {
  if (updateEditorStale()) throw new Error(staleConfigError);
  const trustRequired = updateTrust();
  const type = $('node-type').value;
  const data = {
    type,
    name: $('name').value.trim(),
    listen_port: $('listen_port').valueAsNumber,
    relay_enabled: $('relay_enabled').checked,
    server: $('server').value.trim(),
    server_port: $('server_port').valueAsNumber,
  };
  if (editor.dataset.id && editorConfigVersion !== undefined && editorConfigVersion !== null) {
    data.config_version = editorConfigVersion;
  }
  if (!data.name) {
    $('name').focus();
    throw new Error('Укажите имя узла.');
  }
  if (!Number.isInteger(data.listen_port) || data.listen_port < 1024 || data.listen_port > 65535) {
    $('listen_port').focus();
    throw new Error('Укажите порт SOCKS5 на Relay от 1024 до 65535.');
  }
  if (!data.server) {
    $('server').focus();
    throw new Error('Укажите IP-адрес сервера.');
  }
  if (!/^(?:\d{1,3}\.){3}\d{1,3}$/.test(data.server) && !data.server.includes(':')) {
    $('server').focus();
    throw new Error('В поле сервера нужен IP-адрес, а не доменное имя.');
  }
  if (!Number.isInteger(data.server_port) || data.server_port < 1 || data.server_port > 65535) {
    $('server_port').focus();
    throw new Error('Укажите порт сервера от 1 до 65535.');
  }
  if (portUsed(data.listen_port, 'node', editor.dataset.id)) {
    $('listen_port').focus();
    throw new Error('Этот порт SOCKS5 уже используется узлом или балансировщиком.');
  }
  if (type === 'vless') {
    data.server_name = $('server_name').value.trim();
    data.fingerprint = $('fingerprint').value.trim();
    data.flow = $('flow').value;
    if (!data.server_name) {
      $('server_name').focus();
      throw new Error('Укажите имя сервера (SNI).');
    }
    if (!data.fingerprint) {
      $('fingerprint').focus();
      throw new Error('Укажите отпечаток uTLS.');
    }
    if (!$('access').disabled) {
      data.uuid = $('uuid').value.trim();
      data.public_key = $('public_key').value.trim();
      data.short_id = $('short_id').value.trim();
      if (!data.uuid) {
        $('uuid').focus();
        throw new Error('Укажите UUID.');
      }
      if (!data.public_key) {
        $('public_key').focus();
        throw new Error('Укажите публичный ключ Reality.');
      }
    }
  } else {
    data.socks_auth = $('socks_auth').value;
    if (data.socks_auth === 'password') {
      const node = editor.dataset.id ? state.nodes.find(n => n.id === editor.dataset.id) : null;
      const reuse = !!node && node.type === 'socks5' && node.socks_auth === 'password' &&
        node.server === data.server && node.server_port === data.server_port && !$('socks_replace').checked;
      if (!reuse) {
        const username = $('socks_username').value;
        const password = $('socks_password').value;
        if (!validSocksCredential(username)) {
          $('socks_username').focus();
          throw new Error('Логин SOCKS5: от 1 до 255 байт UTF-8.');
        }
        if (!validSocksCredential(password)) {
          $('socks_password').focus();
          throw new Error('Пароль SOCKS5: от 1 до 255 байт UTF-8.');
        }
        data.socks_username = username;
        data.socks_password = password;
      }
    }
  }
  if (trustRequired && !$('trust-confirm').checked) {
    $('trust-confirm').focus();
    throw new Error('Подтвердите предупреждение о доверии перед сохранением.');
  }
  return data;
}

async function mutate(kind, method, id, body) {
  const path = id ? `/api/${kind}/${encodeURIComponent(id)}` : `/api/${kind}`;
  const response = await fetch(path, {
    method, redirect: 'error', headers: { 'X-Relay': '1', 'Content-Type': 'application/json' },
    body: body && JSON.stringify(body), signal: AbortSignal.timeout(20000),
  }).catch(() => { throw new Error('Нет ответа от шлюза. Обновите состояние перед повторной попыткой.'); });
  if (response.status !== 204) {
    const failure = await response.json().catch(() => null);
    throw new Error(failure?.error || `Шлюз вернул ошибку HTTP ${response.status}.`);
  }
}

for (const dialog of [editor, confirmation]) {
  const form = dialog.querySelector('form');
  const submit = form.querySelector('[type=submit]');
  const deleting = dialog === confirmation;
  const errorBox = $(deleting ? 'delete-error' : 'form-error');
  dialog.oncancel = event => { if (submit.disabled) event.preventDefault(); };
  dialog.onclose = () => {
    form.reset();
    message(errorBox);
    if (!deleting) {
      parseEpoch++;
      clearImport();
      clearSecrets();
      $('node-type').disabled = false;
      $('socks_replace').checked = false;
      $('trust-confirm').checked = false;
      $('trust-box').hidden = true;
      editor.dataset.trustRequired = '';
      $('replace-label').hidden = true;
      $('clear-hint').hidden = true;
      editorConfigSnapshot = '';
      editorConfigVersion = undefined;
      message($('stale-note'));
      message($('import-note'));
    }
  };
  form.onsubmit = async event => {
    event.preventDefault();
    if (submit.disabled) return;
    const id = dialog.dataset.id;
    const kind = deleting ? (dialog.dataset.kind || 'node') : 'node';
    const resource = kind === 'balancer' ? 'balancers' : 'nodes';
    const method = deleting ? 'DELETE' : id ? 'PUT' : 'POST';
    message(errorBox);
    try {
      if (!deleting && updateEditorStale()) throw new Error(staleConfigError);
      const body = deleting ? undefined : payload();
      submit.disabled = true;
      form.inert = true;
      await mutate(resource, method, id, body);
      dialog.close();
      if (deleting) notify(kind === 'balancer' ? 'Балансировочный порт удалён' : 'Узел удалён');
      else notify(id ? 'Изменения сохранены' : 'Узел добавлен');
      refresh();
    } catch (error) {
      message(errorBox, error.message);
    } finally {
      form.inert = false;
      submit.disabled = false;
    }
  };
}

{
  const form = balancerEditor.querySelector('form');
  const submit = form.querySelector('[type=submit]');
  const errorBox = $('balancer-form-error');
  balancerEditor.oncancel = event => { if (submit.disabled) event.preventDefault(); };
  balancerEditor.onclose = () => {
    form.reset();
    message(errorBox);
    $('balancer-hint').textContent = '';
  };
  form.onsubmit = async event => {
    event.preventDefault();
    if (submit.disabled) return;
    const id = balancerEditor.dataset.id;
    const method = id ? 'PUT' : 'POST';
    message(errorBox);
    try {
      const body = balancerPayload();
      submit.disabled = true;
      form.inert = true;
      await mutate('balancers', method, id, body);
      balancerEditor.close();
      notify(id ? 'Балансировочный порт сохранён' : 'Балансировочный порт добавлен');
      refresh();
    } catch (error) {
      message(errorBox, error.message);
    } finally {
      form.inert = false;
      submit.disabled = false;
    }
  };
}

for (const button of document.querySelectorAll('[data-close]')) button.onclick = () => button.closest('dialog').close();
window.addEventListener('pagehide', () => {
  editor.close();
  editor.querySelector('form').reset();
  balancerEditor.close();
  balancerEditor.querySelector('form').reset();
  clearSecrets();
  clearImport();
  $('trust-confirm').checked = false;
  $('trust-box').hidden = true;
  editorConfigSnapshot = '';
  editorConfigVersion = undefined;
  message($('stale-note'));
});
$('node-type').onchange = () => {
  const type = $('node-type').value;
  const isSocks = type === 'socks5';
  parseEpoch++;
  clearImport();
  clearInactiveSecrets(type);
  if (!editor.dataset.id) {
    if (!serverPortEdited) $('server_port').value = isSocks ? 1080 : 443;
    $('relay_enabled').checked = !isSocks;
    $('replace-label').hidden = true;
    $('clear-hint').hidden = true;
    if (isSocks) {
      $('socks_auth').value = 'none';
      $('socks_replace').checked = false;
    } else {
      accessOpen = true;
      setAccess(true);
    }
    $('trust-confirm').checked = false;
  }
  updateEditorVariant();
};
$('server').oninput = () => { updateSocksAccess(); updateTrust(); };
$('server_port').oninput = () => { serverPortEdited = true; updateSocksAccess(); updateTrust(); };
$('relay_enabled').onchange = () => updateTrust();
$('socks_auth').onchange = () => { updateSocksAccess(); updateTrust(); };
$('socks_replace').onchange = () => { updateSocksAccess(); updateTrust(); };
$('add').onclick = () => openEditor();
$('add-balancer').onclick = () => openBalancerEditor();
$('balancer-listen-port').oninput = updateBalancerHint;
$('balancer-policy').onchange = updateBalancerHint;
$('refresh-state').onclick = refresh;
if (window.relayTheme) $('theme-toggle').onclick = window.relayTheme.cycle;
refresh();
if ('EventSource' in window) {
  const stream = new EventSource('/api/events');
  stream.onmessage = event => {
    try {
      render(JSON.parse(event.data));
      setLive(true);
    } catch { setLive(false); }
  };
  stream.onerror = () => setLive(false);
}
setInterval(() => { if (!live && !$('refresh-state').disabled) refresh(); }, 10000);
