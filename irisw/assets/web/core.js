/* TDX-IRISW dashboard core: DOM helpers, API client, viewers, tables. */
'use strict';

const App = {
  views: {},
  viewOrder: [],
  state: {
    theme: 'dark',
    clientErrors: [],
    status: null,
    device: null,
    pendingClass: null,
    pendingChat: null,
    pendingContact: null,
    pendingScript: null,
  },
  stopPoll: null,
  renderToken: 0,
};

function h(tag, attrs) {
  const el = document.createElement(tag);
  if (attrs) {
    for (const key of Object.keys(attrs)) {
      const value = attrs[key];
      if (value === null || value === undefined || value === false) continue;
      if (key === 'class') el.className = value;
      else if (key === 'text') el.textContent = value;
      else if (key === 'style' && typeof value === 'object') Object.assign(el.style, value);
      else if (key === 'dataset') Object.assign(el.dataset, value);
      else if (key.startsWith('on') && typeof value === 'function') el.addEventListener(key.slice(2), value);
      else if (key === 'value') el.value = value;
      else if (key === 'checked' || key === 'disabled' || key === 'selected' || key === 'open' || key === 'hidden' || key === 'multiple' || key === 'readOnly') el[key] = !!value;
      else if (value === true) el.setAttribute(key, '');
      else el.setAttribute(key, String(value));
    }
  }
  for (let i = 2; i < arguments.length; i++) appendValue(el, arguments[i]);
  return el;
}

function appendValue(el, value) {
  if (value === null || value === undefined || value === false) return;
  if (Array.isArray(value)) {
    for (const item of value) appendValue(el, item);
  } else if (value instanceof Node) {
    el.appendChild(value);
  } else {
    el.appendChild(document.createTextNode(String(value)));
  }
}

function clearEl(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
  return el;
}

function frag() {
  const f = document.createDocumentFragment();
  for (let i = 0; i < arguments.length; i++) appendValue(f, arguments[i]);
  return f;
}

/* -- API ---------------------------------------------------------------- */

class ApiError extends Error {
  constructor(code, message, status) {
    super(message);
    this.code = code || 'error';
    this.status = status || 0;
  }
}

/* The server injects the per-process API token as a meta tag in index.html
   so it never has to be fetched from an endpoint other origins could read. */
function apiToken() {
  const meta = document.querySelector('meta[name="irisw-token"]');
  return meta ? (meta.getAttribute('content') || '') : '';
}

async function api(method, path, opts) {
  opts = opts || {};
  let url = path;
  if (opts.params) {
    const q = new URLSearchParams();
    for (const [k, v] of Object.entries(opts.params)) {
      if (v === undefined || v === null || v === '') continue;
      q.set(k, String(v));
    }
    const s = q.toString();
    if (s) url += '?' + s;
  }
  const init = { method: method, headers: {} };
  const token = apiToken();
  if (token) init.headers['X-IRISW-Token'] = token;
  if (method !== 'GET' && opts.body !== undefined) {
    init.headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(opts.body);
  }
  let res;
  try {
    res = await fetch(url, init);
  } catch (err) {
    throw new ApiError('network_error', 'Cannot reach the TDX-IRISW server: ' + (err && err.message ? err.message : 'network failure'), 0);
  }
  let payload = null;
  try {
    payload = await res.json();
  } catch (err) {
    throw new ApiError('bad_response', 'Server returned a non-JSON response (HTTP ' + res.status + ')', res.status);
  }
  if (!payload || payload.ok !== true) {
    const e = (payload && payload.error) || {};
    throw new ApiError(e.code || 'error', e.message || ('Request failed (HTTP ' + res.status + ')'), res.status);
  }
  return payload.data;
}

function apiGet(path, params) { return api('GET', path, { params: params }); }
function apiPost(path, body) { return api('POST', path, { body: body || {} }); }

function recordClientError(err, context) {
  const entry = {
    time: new Date().toISOString(),
    code: err && err.code ? err.code : 'error',
    message: err && err.message ? err.message : String(err),
    context: context || '',
  };
  App.state.clientErrors.unshift(entry);
  if (App.state.clientErrors.length > 60) App.state.clientErrors.length = 60;
  if (typeof App.onClientErrorsChanged === 'function') App.onClientErrorsChanged();
}

function toast(message, kind, context) {
  const box = document.getElementById('toasts');
  if (box) {
    const el = h('div', { class: 'toast ' + (kind || '') , role: 'status' }, message);
    box.appendChild(el);
    setTimeout(function () { if (el.parentNode) el.parentNode.removeChild(el); }, 5200);
  }
  if (kind === 'bad') {
    const err = message instanceof Error ? message : Object.assign(new Error(String(message)), { code: 'client_error' });
    recordClientError(err, context || '');
  }
}

function failToast(err, context) {
  const msg = err && err.message ? err.message : String(err);
  toast(msg, 'bad', context || '');
  return msg;
}

/* -- formatting --------------------------------------------------------- */

function fmtNum(value) {
  if (value === null || value === undefined || value === '') return 'n/a';
  const n = Number(value);
  if (!Number.isFinite(n)) return String(value);
  return n.toLocaleString('en-US');
}

function fmtBytes(value) {
  if (value === null || value === undefined) return 'n/a';
  let size = Number(value);
  if (!Number.isFinite(size)) return String(value);
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let u = 0;
  while (Math.abs(size) >= 1024 && u < units.length - 1) { size /= 1024; u++; }
  return (u === 0 ? Math.round(size) : size.toFixed(1)) + ' ' + units[u];
}

function pad2(n) { return n < 10 ? '0' + n : String(n); }

function fmtMs(ms) {
  if (ms === null || ms === undefined || ms === '') return 'n/a';
  const n = Number(ms);
  if (!Number.isFinite(n)) return String(ms);
  const d = new Date(n);
  if (isNaN(d.getTime())) return String(ms);
  return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate()) + ' ' + pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds());
}

function fmtEpochSec(sec) {
  if (sec === null || sec === undefined) return 'n/a';
  return fmtMs(Number(sec) * 1000);
}

function fmtIsoTime(iso) {
  if (!iso) return 'n/a';
  const d = new Date(iso);
  if (isNaN(d.getTime())) return String(iso);
  return fmtMs(d.getTime());
}

function fmtSeconds(value) {
  const n = Number(value);
  if (!Number.isFinite(n)) return 'n/a';
  if (n < 1) return Math.round(n * 1000) + ' ms';
  if (n < 120) return n.toFixed(n < 10 ? 2 : 1) + ' s';
  return Math.round(n / 60) + ' min';
}

function shortText(value, max) {
  if (value === null || value === undefined) return '';
  const s = String(value).replace(/\s+/g, ' ');
  const m = max || 80;
  return s.length > m ? s.slice(0, m - 1) + '...' : s;
}

function errMessage(err) {
  return err && err.message ? err.message : String(err);
}

/* -- states ------------------------------------------------------------- */

function loadingEl(label) {
  return h('div', { class: 'state state-loading', role: 'status' }, h('span', { class: 'spinner', 'aria-hidden': 'true' }), h('span', { class: 'state-title', text: label || 'Loading' }));
}

function emptyEl(title, detail, action) {
  return h('div', { class: 'state state-empty' }, h('span', { class: 'state-title', text: title || 'Nothing here yet' }), detail ? h('span', { class: 'state-detail', text: detail }) : null, action || null);
}

function errorEl(err, retry) {
  const code = err && err.code ? ' [' + err.code + ']' : '';
  return h(
    'div',
    { class: 'state state-error', role: 'alert' },
    h('span', { class: 'state-title', text: 'Request failed' + code }),
    h('span', { class: 'state-detail', text: errMessage(err) }),
    retry ? h('button', { class: 'btn small', type: 'button', onclick: retry }, 'Retry') : null
  );
}

function badge(text, tone) {
  return h('span', { class: 'badge ' + (tone || '') , text: text });
}

function statEl(label, value, note, tone) {
  return h(
    'div',
    { class: 'stat ' + (tone || '') },
    h('div', { class: 'stat-label', text: label }),
    h('div', { class: 'stat-value' + (String(value).length > 16 ? ' small-value' : ''), text: value === null || value === undefined ? 'n/a' : String(value) }),
    note ? h('div', { class: 'stat-note', text: note }) : null
  );
}

function defsEl(pairs) {
  const dl = h('dl', { class: 'defs' });
  for (const pair of pairs) {
    if (!pair) continue;
    dl.appendChild(h('dt', { text: pair[0] }));
    const dd = h('dd');
    appendValue(dd, pair[1] === null || pair[1] === undefined ? 'n/a' : pair[1]);
    dl.appendChild(dd);
  }
  return dl;
}

function fieldEl(label, control, hint, cls) {
  return h('div', { class: 'field ' + (cls || '') }, label ? h('label', { text: label }) : null, control, hint ? h('span', { class: 'hint', text: hint }) : null);
}

function panelEl(opts) {
  opts = opts || {};
  const head = opts.title || opts.sub || opts.actions
    ? h('div', { class: 'panel-head' },
        opts.title ? h('span', { class: 'panel-title', text: opts.title }) : null,
        opts.sub ? h('span', { class: 'panel-sub', text: opts.sub }) : null,
        opts.actions ? h('div', { class: 'panel-actions' }, opts.actions) : null)
    : null;
  const body = h('div', { class: opts.flush ? '' : 'panel-body' });
  for (let i = 2; i < arguments.length; i++) appendValue(body, arguments[i]);
  return h('section', { class: 'panel ' + (opts.class || '') }, head, body);
}

function tabsEl(items, active, onPick) {
  return h('div', { class: 'tabs', role: 'tablist' },
    items.map(function (item) {
      return h('button', {
        class: 'tab' + (item.id === active ? ' active' : ''),
        type: 'button', role: 'tab', 'aria-selected': item.id === active ? 'true' : 'false',
        onclick: function () { onPick(item.id); },
      }, item.label, item.count !== undefined && item.count !== null ? h('span', { class: 'count', text: item.count }) : null);
    }));
}

/* -- copy --------------------------------------------------------------- */

async function copyText(text) {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
    } else {
      const ta = h('textarea', { style: { position: 'fixed', opacity: '0' } });
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
    }
    toast('Copied to clipboard', 'ok');
  } catch (err) {
    toast('Copy failed: ' + errMessage(err), 'bad');
  }
}

function copyBtn(getText, label) {
  return h('button', { class: 'btn ghost small', type: 'button', onclick: function () { copyText(getText()); } }, label || 'Copy');
}

/* -- syntax highlighting ------------------------------------------------ */

function highlightJson(text) {
  const out = document.createDocumentFragment();
  const re = /("(?:\\u[a-fA-F0-9]{4}|\\[^u]|[^\\"])*")(\s*:)?|\b(true|false)\b|\b(null)\b|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/g;
  let last = 0;
  let m;
  while ((m = re.exec(text)) !== null) {
    if (m.index > last) out.appendChild(document.createTextNode(text.slice(last, m.index)));
    if (m[1] !== undefined) {
      if (m[2] !== undefined) {
        out.appendChild(h('span', { class: 'tok-key', text: m[1] }));
        out.appendChild(document.createTextNode(m[2]));
      } else {
        out.appendChild(h('span', { class: 'tok-str', text: m[1] }));
      }
    } else if (m[3] !== undefined) out.appendChild(h('span', { class: 'tok-bool', text: m[3] }));
    else if (m[4] !== undefined) out.appendChild(h('span', { class: 'tok-null', text: m[4] }));
    else if (m[5] !== undefined) out.appendChild(h('span', { class: 'tok-num', text: m[5] }));
    last = re.lastIndex;
  }
  if (last < text.length) out.appendChild(document.createTextNode(text.slice(last)));
  return out;
}

function highlightXml(text) {
  const out = document.createDocumentFragment();
  const re = /(<!--[\s\S]*?-->)|(<\/?)([\w:.-]+)((?:\s+[\w:.-]+\s*=\s*(?:"[^"]*"|'[^']*'))*)(\s*\/?>)|([^<]+)/g;
  let last = 0;
  let m;
  while ((m = re.exec(text)) !== null) {
    if (m.index > last) out.appendChild(document.createTextNode(text.slice(last, m.index)));
    if (m[1] !== undefined) {
      out.appendChild(h('span', { class: 'tok-comment', text: m[1] }));
    } else if (m[3] !== undefined) {
      out.appendChild(h('span', { class: 'tok-punct', text: m[2] }));
      out.appendChild(h('span', { class: 'tok-tag', text: m[3] }));
      if (m[4]) {
        const attrRe = /(\s+)([\w:.-]+)(\s*=\s*)("[^"]*"|'[^']*')/g;
        let am;
        while ((am = attrRe.exec(m[4])) !== null) {
          out.appendChild(document.createTextNode(am[1]));
          out.appendChild(h('span', { class: 'tok-attr', text: am[2] }));
          out.appendChild(h('span', { class: 'tok-punct', text: am[3] }));
          out.appendChild(h('span', { class: 'tok-str', text: am[4] }));
        }
      }
      out.appendChild(h('span', { class: 'tok-punct', text: m[5] }));
    } else if (m[6] !== undefined) {
      out.appendChild(document.createTextNode(m[6]));
    }
    last = re.lastIndex;
  }
  if (last < text.length) out.appendChild(document.createTextNode(text.slice(last)));
  return out;
}

function rawPre(text, lang) {
  const pre = h('pre', { class: 'raw-pre' });
  if (lang === 'json') pre.appendChild(highlightJson(text));
  else if (lang === 'xml') pre.appendChild(highlightXml(text));
  else pre.textContent = text;
  return pre;
}

/* -- JSON tree ---------------------------------------------------------- */

function primitiveSpan(value) {
  if (value === null) return h('span', { class: 'jt-null', text: 'null' });
  if (value === undefined) return h('span', { class: 'jt-null', text: 'undefined' });
  if (typeof value === 'string') {
    if (value.length <= 300) return h('span', { class: 'jt-str', text: JSON.stringify(value) });
    const span = h('span', { class: 'jt-str', text: JSON.stringify(value.slice(0, 300)).slice(0, -1) + '..."' });
    const btn = h('button', { class: 'jt-more', type: 'button', text: 'show all (' + value.length + ' chars)' });
    btn.addEventListener('click', function (ev) {
      ev.preventDefault();
      span.textContent = JSON.stringify(value);
      btn.remove();
    });
    return frag(span, btn);
  }
  if (typeof value === 'number') return h('span', { class: 'jt-num', text: String(value) });
  if (typeof value === 'boolean') return h('span', { class: 'jt-bool', text: String(value) });
  return h('span', { class: 'jt-str', text: JSON.stringify(value) });
}

function treeNode(value, key, depth, opts) {
  const keyEl = key === null || key === undefined ? null : h('span', { class: 'jt-key', text: key + ': ' });
  if (value !== null && typeof value === 'object') {
    const isArray = Array.isArray(value);
    const entries = isArray ? value.map(function (v, i) { return [String(i), v]; }) : Object.entries(value);
    const summary = h('summary', null,
      keyEl,
      h('span', { class: 'jt-meta', text: (isArray ? 'Array(' + entries.length + ')' : '{' + entries.length + ' keys}') }));
    const node = h('details', { class: 'jt-node', open: depth < opts.depth && entries.length > 0 }, summary);
    if (entries.length) {
      const kids = h('div', { class: 'jt-children' });
      const MAX = 200;
      const addRange = function (from, to) {
        for (let i = from; i < to; i++) kids.appendChild(treeNode(entries[i][1], entries[i][0], depth + 1, opts));
      };
      addRange(0, Math.min(entries.length, MAX));
      if (entries.length > MAX) {
        const more = h('button', { class: 'jt-more', type: 'button', text: 'show ' + (entries.length - MAX) + ' more' });
        more.addEventListener('click', function (ev) {
          ev.preventDefault();
          addRange(MAX, entries.length);
          more.remove();
        });
        kids.appendChild(h('div', { class: 'jt-line' }, more));
      }
      node.appendChild(kids);
    }
    return node;
  }
  return h('div', { class: 'jt-line' }, keyEl, primitiveSpan(value));
}

function jsonTree(value, opts) {
  const options = Object.assign({ depth: 2 }, opts || {});
  const root = h('div', { class: 'jt' });
  root.appendChild(treeNode(value, null, 0, options));
  return root;
}

/* -- data view: Tree / Raw / (XML) -------------------------------------- */

function dataView(value, opts) {
  opts = opts || {};
  const lang = opts.lang || 'json';
  const rawText = opts.raw !== undefined ? opts.raw : (typeof value === 'string' ? value : JSON.stringify(value, null, 2));
  const hasTree = opts.tree !== false && value !== undefined && lang !== 'xml' && lang !== 'text';
  const wrap = h('div', { class: 'data-view' });
  const body = h('div', { class: 'data-view-body' });
  const bar = h('div', { class: 'data-view-bar' });
  const panels = {};
  const tabButtons = {};

  panels.raw = h('div', null, rawPre(rawText, lang));
  if (hasTree) {
    panels.tree = h('div', null, jsonTree(value, { depth: opts.depth === undefined ? 2 : opts.depth }));
  }
  const initial = hasTree && opts.tab !== 'raw' ? 'tree' : 'raw';
  const order = hasTree ? ['tree', 'raw'] : ['raw'];

  function select(id) {
    for (const key of order) {
      if (tabButtons[key]) {
        tabButtons[key].classList.toggle('active', key === id);
        tabButtons[key].setAttribute('aria-selected', key === id ? 'true' : 'false');
      }
    }
    clearEl(body);
    if (opts.maxHeight) body.style.maxHeight = opts.maxHeight;
    body.appendChild(panels[id]);
  }

  for (const id of order) {
    tabButtons[id] = h('button', {
      class: 'tab' + (id === initial ? ' active' : ''), type: 'button', role: 'tab',
      text: id === 'tree' ? 'Tree' : (lang === 'xml' ? 'XML' : 'Raw'),
      onclick: function () { select(id); },
    });
    bar.appendChild(tabButtons[id]);
  }
  bar.appendChild(h('span', { class: 'spacer' }));
  bar.appendChild(copyBtn(function () { return rawText; }));
  wrap.appendChild(bar);
  wrap.appendChild(body);
  select(initial);
  return wrap;
}

/* -- tables ------------------------------------------------------------- */

function renderCell(col, row) {
  if (typeof col.render === 'function') {
    const out = col.render(row);
    return out === undefined || out === null ? '' : out;
  }
  const value = row[col.key];
  if (value === null || value === undefined) return '';
  if (typeof value === 'object') return JSON.stringify(value);
  return String(value);
}

function tableEl(columns, rows, opts) {
  opts = opts || {};
  const table = h('table', { class: 'table' + (opts.onRowClick ? ' clickable' : '') });
  const headRow = h('tr');
  for (const col of columns) {
    headRow.appendChild(h('th', { class: (col.className || '') + (col.numeric ? ' num' : ''), text: col.label || col.key || '' }));
  }
  table.appendChild(h('thead', null, headRow));
  const tbody = h('tbody');
  rows.forEach(function (row, index) {
    const key = opts.rowKey ? opts.rowKey(row, index) : index;
    const tr = h('tr', { class: opts.selectedKey !== undefined && opts.selectedKey === key ? 'selected' : '' });
    for (const col of columns) {
      const td = h('td', { class: (col.className || '') + (col.numeric ? ' num' : '') });
      const cell = renderCell(col, row);
      appendValue(td, cell);
      if (col.title && typeof cell === 'string') td.title = cell;
      tr.appendChild(td);
    }
    if (opts.onRowClick) {
      tr.tabIndex = 0;
      tr.addEventListener('click', function () { opts.onRowClick(row, index); });
      tr.addEventListener('keydown', function (ev) {
        if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); opts.onRowClick(row, index); }
      });
    }
    tbody.appendChild(tr);
  });
  table.appendChild(tbody);
  const wrap = h('div', { class: 'table-wrap' + (opts.maxHeight ? ' table-scroll' : '') });
  if (opts.maxHeight) wrap.style.maxHeight = opts.maxHeight;
  wrap.appendChild(table);
  return wrap;
}

function pagerEl(info) {
  const { total, limit, offset, onPage } = info;
  const from = total === 0 ? 0 : offset + 1;
  const to = Math.min(total, offset + limit);
  return h('div', { class: 'pager' },
    h('button', { class: 'btn small', type: 'button', disabled: offset <= 0, onclick: function () { onPage(Math.max(0, offset - limit)); } }, 'Prev'),
    h('button', { class: 'btn small', type: 'button', disabled: to >= total, onclick: function () { onPage(offset + limit); } }, 'Next'),
    h('span', { class: 'range', text: 'Showing ' + fmtNum(from) + '-' + fmtNum(to) + ' of ' + fmtNum(total) }));
}

/* -- forms -------------------------------------------------------------- */

function inputVal(el) { return el && el.value !== undefined ? el.value : ''; }
function intVal(el, fallback) {
  const n = parseInt(inputVal(el), 10);
  return Number.isFinite(n) ? n : fallback;
}
function checkedVal(el) { return !!(el && el.checked); }

async function busy(btn, fn) {
  if (!btn) return fn();
  const oldText = btn.textContent;
  btn.disabled = true;
  try {
    return await fn();
  } finally {
    btn.disabled = false;
    if (btn.isConnected) btn.textContent = oldText;
  }
}

function toggleBtn(label, active, onChange, title) {
  return h('button', {
    class: 'btn small' + (active ? ' active' : ''), type: 'button', title: title || '',
    'aria-pressed': active ? 'true' : 'false',
    onclick: function (ev) { onChange(!active, ev.currentTarget); },
  }, label);
}

function issueNote(text, tone) {
  return h('div', { class: 'issue-note ' + (tone || ''), text: text });
}

/* -- object field helpers ---------------------------------------------- */

function processTable(processes) {
  if (!processes || !processes.length) return emptyEl('No WhatsApp process found', 'Start WhatsApp on the device or check that root access is working.');
  return tableEl(
    [
      { key: 'pid', label: 'PID', numeric: true },
      { key: 'user', label: 'User' },
      { key: 'name', label: 'Process' },
      { key: 'is_main', label: 'Main', render: function (r) { return r.is_main ? badge('main', 'accent') : ''; } },
    ],
    processes
  );
}

function parseJsonInput(text) {
  try {
    return { ok: true, value: JSON.parse(text) };
  } catch (err) {
    return { ok: false, error: errMessage(err) };
  }
}
