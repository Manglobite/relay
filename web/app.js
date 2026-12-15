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
  const headers = ['Выходной узел', 'SOCKS5', 'Маршрут'].map(text => element('th', '', text));
  for (const { label } of paths) {
    const th = element('th');
    th.title = label;
    th.append(element('span', 'relay-name', label));
    headers.push(th);
  }
  $('columns').replaceChildren(...headers, element('th', '', 'Действия'));
  $('rows').replaceChildren(...nodes.map(({ id, name, server, server_port, listen_port }) => {
    const row = element('tr');
    const head = element('th');
    head.scope = 'row';
    head.title = name;
    head.append(element('span', 'node', name), element('span', 'endpoint', address(server, server_port)));
    row.append(head);
    const port = row.insertCell();
    port.className = 'port';
    port.append(element('code', '', listen_port));
    row.insertCell().className = 'state';
    for (const { via, label } of paths) {
      const cell = row.insertCell();
      cell.className = 'path';
      cell.append(element('span', 'relay-name', label));
      if (via === id) {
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
  $('probe-path').textContent = `${exit.name} · ${relay ? `через ${relay.name}` : 'напрямую'}`;
  $('probe-result').textContent = result(route);
  message($('probe-error'), route?.error);
  $('probe-time').textContent = route?.checked_at ? `Проверено: ${new Date(route.checked_at).toLocaleString('ru-RU')}` : '';
}

function renderMatrix(nodes) {
  const paths = [{ via: '', label: 'Напрямую' }];
  for (const n of nodes) if (n.relay_enabled) paths.push({ via: n.id, label: `через ${n.name}` });
  const key = JSON.stringify(nodes.map(n => [n.id, n.name, n.server, n.server_port, n.listen_port, n.relay_enabled]));
  if (key !== layoutKey) {
    buildMatrix(nodes, paths);
    layoutKey = key;
    $('rows').closest('.matrix-scroll').hidden = !nodes.length;
    message($('empty'), nodes.length ? '' : 'Узлов пока нет. Добавьте первый узел для проверки маршрутов.');
  }
  nodes.forEach((node, i) => {
    const { cells } = $('rows').rows[i];
    const routes = new Map(node.routes.map(r => [r.via, r]));
    cells[2].replaceChildren(element('span', `badge ${node.status.toLowerCase()}`, node.status));
    if (node.status === 'RELAY') {
      const label = paths.find(p => p.via === node.via)?.label || `через ${node.via}`;
      const via = element('span', 'via', label);
      via.title = label;
      cells[2].append(via);
    }
    paths.forEach(({ via, label }, j) => {
      if (via === node.id) return;
      const button = cells[3 + j].lastElementChild;
      const route = routes.get(via);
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
const secrets = ['uuid', 'public_key', 'short_id'];
const tcpError = 'Поддерживается только VLESS по TCP без дополнительного транспорта.';
const tlsError = 'Требуются Reality и uTLS с отпечатком клиента.';
let outbounds = [];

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
  resetChoice();
  $('source').value = '';
  $('file').value = '';
  $('importer').open = false;
}

function setAccess(enabled) {
  $('replace').checked = enabled;
  $('access').disabled = $('access').hidden = !enabled;
  if (!enabled) for (const key of secrets) $(key).value = '';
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
  const file = $('file').files[0];
  $('parse').disabled = true;
  try {
    let profile;
    if (outbounds.length) {
      profile = fromOutbound(outbounds[$('outbound').selectedIndex]);
    } else {
      const text = file ? await file.text().catch(() => { throw new Error('Не удалось прочитать файл.'); }) : $('source').value;
      if (!editor.open || file !== $('file').files[0]) return;
      profile = parseSource(text.trim());
      if (!profile) return;
    }
    checkProfile(profile);
    if (!$('name').value.trim()) $('name').value = typeof profile.name === 'string' && profile.name.trim() || profile.server;
    setAccess(true);
    for (const key of [...remoteFields, ...secrets]) $(key).value = profile[key];
    clearImport();
    message($('form-error'));
    message($('import-note'), 'Поля и параметры доступа заполнены. Проверьте имя и порт SOCKS5 перед сохранением.');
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

function openEditor(id = '') {
  const node = state.nodes.find(n => n.id === id);
  editor.dataset.id = id;
  $('form-title').textContent = node ? 'Изменить узел' : 'Добавить узел';
  $('save').textContent = node ? 'Сохранить' : 'Добавить узел';
  $('replace-label').hidden = $('clear-hint').hidden = !node;
  setAccess(!node);
  if (node) {
    for (const key of ['name', 'listen_port', ...remoteFields]) $(key).value = node[key];
    $('relay_enabled').checked = node.relay_enabled;
  } else {
    $('listen_port').value = nextFreePort();
  }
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
  const data = { relay_enabled: $('relay_enabled').checked };
  const fields = ['name', 'listen_port', ...remoteFields];
  if (!$('access').disabled) fields.push(...secrets);
  for (const key of fields) {
    const field = $(key);
    data[key] = field.type === 'number' ? field.valueAsNumber : field.value.trim();
    if (field.required && !data[key]) { field.focus(); throw new Error('Заполните обязательное поле.'); }
  }
  if (!/^(?:\d{1,3}\.){3}\d{1,3}$/.test(data.server) && !data.server.includes(':')) {
    $('server').focus();
    throw new Error('В поле сервера нужен IP-адрес, а не доменное имя. Укажите домен в SNI.');
  }
  if (portUsed(data.listen_port, 'node', editor.dataset.id)) {
    $('listen_port').focus();
    throw new Error('Этот порт SOCKS5 уже используется узлом или балансировщиком.');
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
    if (!deleting) { clearImport(); message($('import-note')); }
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
  clearImport();
});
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
