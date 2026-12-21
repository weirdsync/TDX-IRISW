/* TDX-IRISW dashboard shell: navigation, hash router, theme, status, search. */
(function () {
  'use strict';

  const GROUPS = [
    { name: 'Inspect', views: ['overview', 'runtime', 'discovery', 'hooks', 'objects'] },
    { name: 'Data', views: ['messaging', 'database', 'profile', 'media'] },
    { name: 'Tools', views: ['compatibility', 'patches', 'tdxlog', 'scripts', 'plugins', 'reports', 'logs'] },
  ];
  const VIEW_LABELS = {
    overview: 'Overview',
    runtime: 'Runtime',
    discovery: 'Discovery',
    hooks: 'Hooks',
    objects: 'Objects',
    messaging: 'Messaging',
    database: 'Database',
    profile: 'Profile',
    media: 'Media',
    compatibility: 'Compatibility',
    patches: 'Patches',
    tdxlog: 'tdx.log',
    scripts: 'Scripts',
    plugins: 'Plugins',
    reports: 'Reports',
    logs: 'Logs',
  };

  const viewEl = document.getElementById('view');
  const navEl = document.getElementById('nav');
  const titleEl = document.getElementById('view-title');
  const subEl = document.getElementById('view-sub');
  const pillsEl = document.getElementById('status-pills');
  const themeBtn = document.getElementById('theme-toggle');
  const menuBtn = document.getElementById('menu-toggle');
  const homeTag = document.getElementById('home-tag');
  const searchInput = document.getElementById('global-search');
  const resultsEl = document.getElementById('search-results');
  const targetSelect = document.getElementById('target-select');
  let navBadges = { logs: null };
  let currentView = null;
  let statusTimer = null;
  let targetLoading = false;

  /* -- theme ------------------------------------------------------------ */

  function applyTheme(theme) {
    const next = theme === 'light' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    App.state.theme = next;
    try { localStorage.setItem('irisw.theme', next); } catch (err) { /* private mode */ }
    if (themeBtn) {
      themeBtn.textContent = next === 'dark' ? 'Theme: dark' : 'Theme: light';
      themeBtn.setAttribute('aria-label', 'Switch to ' + (next === 'dark' ? 'light' : 'dark') + ' theme');
    }
  }

  function initTheme() {
    let stored = null;
    try { stored = localStorage.getItem('irisw.theme'); } catch (err) { stored = null; }
    applyTheme(stored || document.documentElement.getAttribute('data-theme') || 'dark');
    if (themeBtn) {
      themeBtn.addEventListener('click', function () {
        applyTheme(App.state.theme === 'dark' ? 'light' : 'dark');
      });
    }
  }

  /* -- nav -------------------------------------------------------------- */

  function buildNav() {
    clearEl(navEl);
    for (const group of GROUPS) {
      const items = group.views.filter(function (id) { return App.views[id]; });
      if (!items.length) continue;
      navEl.appendChild(h('div', { class: 'nav-label', text: group.name }));
      for (const id of items) {
        const view = App.views[id];
        const btn = h('button', {
          class: 'nav-item', type: 'button', dataset: { view: id },
          onclick: function () { navigate(id); },
        }, h('span', { text: view.title || VIEW_LABELS[id] || id }));
        if (id === 'logs' || id === 'hooks') {
          const count = h('span', { class: 'nav-count', hidden: true });
          btn.appendChild(count);
          navBadges[id] = count;
        }
        navEl.appendChild(btn);
      }
    }
  }

  function markActive(id) {
    for (const btn of navEl.querySelectorAll('.nav-item')) {
      const active = btn.dataset.view === id;
      btn.classList.toggle('active', active);
      if (active) btn.setAttribute('aria-current', 'page');
      else btn.removeAttribute('aria-current');
    }
  }

  /* -- router ----------------------------------------------------------- */

  function viewIdFromHash() {
    const raw = (location.hash || '').replace(/^#\/?/, '').split('?')[0].trim();
    return raw || 'overview';
  }

  function navigate(id) {
    if (viewIdFromHash() === id) {
      route();
    } else {
      location.hash = '#/' + id;
    }
  }

  async function route() {
    const id = viewIdFromHash();
    if (typeof App.stopPoll === 'function') {
      try { App.stopPoll(); } catch (err) { /* ignore */ }
    }
    App.stopPoll = null;
    if (typeof App.onClientErrorsChanged === 'function') App.onClientErrorsChanged = null;
    currentView = id;
    markActive(id);
    document.body.classList.remove('nav-open');
    if (menuBtn) menuBtn.setAttribute('aria-expanded', 'false');
    const token = ++App.renderToken;
    const view = App.views[id];
    if (!view) {
      titleEl.textContent = 'Not found';
      subEl.textContent = 'Unknown view';
      clearEl(viewEl);
      const btn = h('button', { class: 'btn small primary', type: 'button', onclick: function () { navigate('overview'); } }, 'Open Overview');
      viewEl.appendChild(panelEl({ title: 'Unknown view: ' + id }, emptyEl('That section does not exist', 'Pick a section from the sidebar or return to the overview.', btn)));
      return;
    }
    titleEl.textContent = view.title || VIEW_LABELS[id] || id;
    subEl.textContent = view.subtitle || '';
    document.title = (view.title || VIEW_LABELS[id] || id) + ' | TDX-IRISW';
    clearEl(viewEl);
    try {
      await view.render(viewEl);
    } catch (err) {
      if (token !== App.renderToken) return;
      recordClientError(err, 'view.' + id);
      clearEl(viewEl);
      viewEl.appendChild(panelEl({ title: 'View failed to render' }, errorEl(err, route)));
    }
  }

  /* -- status pills ----------------------------------------------------- */

  function renderPills(ov) {
    clearEl(pillsEl);
    if (!ov) {
      pillsEl.appendChild(h('span', { class: 'pill idle' }, h('span', { class: 'dot' }), 'Server unreachable'));
      return;
    }
    const runtime = ov.runtime || {};
    const attached = !!runtime.attached;
    const runtimePill = h('button', {
      class: 'pill ' + (attached ? 'ok' : 'idle'), type: 'button', style: { cursor: 'pointer' },
      title: 'Open Runtime', onclick: function () { navigate('runtime'); },
    }, h('span', { class: 'dot' }), attached ? 'attached pid ' + runtime.pid : 'detached');
    pillsEl.appendChild(runtimePill);

    const snaps = ov.snapshots || {};
    const keys = Object.keys(snaps);
    const ready = keys.filter(function (k) { return snaps[k].exists; }).length;
    const snapPill = h('button', {
      class: 'pill ' + (keys.length && ready === keys.length ? 'ok' : (ready ? 'warn' : 'idle')), type: 'button', style: { cursor: 'pointer' },
      title: 'Open Database', onclick: function () { navigate('database'); },
    }, h('span', { class: 'dot' }), 'snapshots ' + ready + '/' + keys.length);
    pillsEl.appendChild(snapPill);

    const errors = (ov.events && ov.events.errors) || 0;
    const errorPill = h('button', {
      class: 'pill ' + (errors ? 'bad' : 'ok'), type: 'button', style: { cursor: 'pointer' },
      title: 'Open Logs', onclick: function () { navigate('logs'); },
    }, h('span', { class: 'dot' }), errors + ' error' + (errors === 1 ? '' : 's'));
    pillsEl.appendChild(errorPill);

    if (navBadges.logs) {
      if (errors) { navBadges.logs.hidden = false; navBadges.logs.textContent = String(errors); navBadges.logs.classList.add('bad'); }
      else { navBadges.logs.hidden = true; navBadges.logs.classList.remove('bad'); }
    }
    if (ov.paths && ov.paths.home && homeTag) homeTag.textContent = 'home: ' + ov.paths.home;
  }

  async function refreshStatus() {
    try {
      const ov = await apiGet('/api/overview');
      App.state.overview = ov;
      renderPills(ov);
      if (navBadges.hooks) {
        const buffered = (ov.runtime && ov.runtime.hook_events_buffered) || 0;
        if (buffered) { navBadges.hooks.hidden = false; navBadges.hooks.textContent = String(buffered); }
        else navBadges.hooks.hidden = true;
      }
    } catch (err) {
      App.state.overview = null;
      renderPills(null);
    }
  }

  function startStatusTimer() {
    if (statusTimer) clearInterval(statusTimer);
    statusTimer = setInterval(function () {
      if (!document.hidden) refreshStatus();
    }, 8000);
    document.addEventListener('visibilitychange', function () {
      if (!document.hidden) refreshStatus();
    });
  }

  /* -- client error hook for shell-level errors ------------------------- */

  App.onClientErrorsChanged = null;

  /* -- target selector -------------------------------------------------- */

  function setTargetOptions(data) {
    if (!targetSelect) return;
    clearEl(targetSelect);
    const targets = (data && data.targets) || [];
    const currentKey = data && data.current ? data.current.key : '';
    if (!targets.length) {
      targetSelect.appendChild(h('option', { value: '', text: 'No targets detected' }));
      targetSelect.disabled = true;
      return;
    }
    for (const t of targets) {
      const notes = ['user ' + t.user_id];
      if (t.clone) notes.push('clone');
      if (t.running) notes.push('running');
      else if (t.running === false) notes.push('stopped');
      const text = t.package + ' [' + notes.join(', ') + ']';
      targetSelect.appendChild(h('option', {
        value: t.key, text: text, selected: t.key === currentKey || !!t.current,
      }));
    }
    targetSelect.disabled = false;
    targetSelect.title = data && data.current ? 'Active target: ' + data.current.label : 'Select target';
  }

  async function loadTargets() {
    if (!targetSelect || targetLoading) return;
    targetLoading = true;
    try {
      const data = await apiGet('/api/targets');
      App.state.targets = data;
      setTargetOptions(data);
    } catch (err) {
      clearEl(targetSelect);
      targetSelect.appendChild(h('option', { value: '', text: 'Targets unavailable' }));
      targetSelect.disabled = true;
    } finally {
      targetLoading = false;
    }
  }

  function initTargets() {
    if (!targetSelect) return;
    targetSelect.addEventListener('change', async function () {
      const key = targetSelect.value;
      if (!key) return;
      targetSelect.disabled = true;
      try {
        const res = await apiPost('/api/target/select', { key: key });
        toast('Target: ' + res.label, 'ok');
        App.reload();
        loadTargets();
      } catch (err) {
        failToast(err, 'target.select');
        loadTargets();
      }
    });
    loadTargets();
  }

  /* -- global search ---------------------------------------------------- */

  let searchTimer = null;
  let searchSeq = 0;

  function hideSearch() {
    resultsEl.hidden = true;
    clearEl(resultsEl);
  }

  function gotoResult(viewId, apply) {
    apply();
    hideSearch();
    searchInput.value = '';
    navigate(viewId);
  }

  function addGroup(groupLabel, items, renderItem) {
    if (!items.length) return;
    resultsEl.appendChild(h('div', { class: 'sg-group micro', text: groupLabel }));
    for (const item of items) resultsEl.appendChild(renderItem(item));
  }

  function addGroupError(groupLabel, err) {
    resultsEl.appendChild(h('div', { class: 'sg-group micro', text: groupLabel }));
    resultsEl.appendChild(h('div', { class: 'sg-empty small', text: 'Unavailable: ' + errMessage(err) }));
  }

  function resultButton(main, meta, onClick) {
    return h('button', {
      class: 'sg-item', type: 'button',
      onclick: onClick,
    },
      h('span', { class: 'sg-main', text: main }),
      meta ? h('span', { class: 'sg-meta mono small muted nowrap', text: meta }) : null);
  }

  async function runSearch(seq, q) {
    const requests = await Promise.allSettled([
      apiGet('/api/classes/search', { q: q, limit: 8 }),
      apiGet('/api/messaging/chats', { q: q, limit: 8, kind: 'all' }),
      apiGet('/api/profile/contacts', { q: q, limit: 8 }),
      apiGet('/api/scripts'),
    ]);
    if (seq !== searchSeq) return;
    clearEl(resultsEl);
    resultsEl.hidden = false;
    const [classes, chats, contacts, scripts] = requests;
    let any = false;

    if (classes.status === 'fulfilled') {
      const list = (classes.value.results || []).slice(0, 8);
      if (list.length) {
        any = true;
        addGroup('Classes', list, function (item) {
          return resultButton(item.name, item.dex, function () {
            gotoResult('discovery', function () { App.state.pendingClass = item.name; });
          });
        });
      }
    } else {
      any = true;
      addGroupError('Classes', classes.reason);
    }

    if (chats.status === 'fulfilled') {
      const list = (chats.value.chats || []).slice(0, 8);
      if (list.length) {
        any = true;
        addGroup('Chats', list, function (item) {
          return resultButton(item.name, item.kind || 'chat', function () {
            gotoResult('messaging', function () { App.state.pendingChat = item; });
          });
        });
      }
    } else if (chats.reason && chats.reason.code !== 'snapshot_missing') {
      any = true;
      addGroupError('Chats', chats.reason);
    }

    if (contacts.status === 'fulfilled') {
      const list = (contacts.value.contacts || []).slice(0, 8);
      if (list.length) {
        any = true;
        addGroup('Contacts', list, function (item) {
          const label = item.name || item.number || item.jid;
          return resultButton(label, item.jid, function () {
            gotoResult('profile', function () { App.state.pendingContact = item.jid; });
          });
        });
      }
    } else if (contacts.reason && contacts.reason.code !== 'snapshot_missing' && contacts.reason.code !== 'database_error') {
      any = true;
      addGroupError('Contacts', contacts.reason);
    }

    if (scripts.status === 'fulfilled') {
      const needle = q.toLowerCase();
      const list = (scripts.value.scripts || []).filter(function (s) {
        return (s.id + ' ' + s.name + ' ' + (s.description || '') + ' ' + (s.tags || []).join(' ')).toLowerCase().indexOf(needle) !== -1;
      }).slice(0, 8);
      if (list.length) {
        any = true;
        addGroup('Scripts', list, function (item) {
          return resultButton(item.name + ' (' + item.id + ')', item.source, function () {
            gotoResult('scripts', function () { App.state.pendingScript = item.id; });
          });
        });
      }
    }

    if (!any) {
      resultsEl.appendChild(h('div', { class: 'sg-empty', text: 'No matches for "' + q + '" in indexed classes, chats, contacts or scripts.' }));
    }
  }

  function initSearch() {
    if (!searchInput) return;
    searchInput.addEventListener('input', function () {
      const q = searchInput.value.trim();
      if (searchTimer) clearTimeout(searchTimer);
      if (q.length < 2) {
        searchSeq++;
        hideSearch();
        return;
      }
      searchTimer = setTimeout(function () {
        const seq = ++searchSeq;
        resultsEl.hidden = false;
        clearEl(resultsEl);
        resultsEl.appendChild(h('div', { class: 'sg-empty', text: 'Searching...' }));
        runSearch(seq, q);
      }, 220);
    });
    searchInput.addEventListener('keydown', function (ev) {
      if (ev.key === 'Escape') { hideSearch(); searchInput.blur(); }
    });
    document.addEventListener('click', function (ev) {
      if (!ev.target.closest || !ev.target.closest('.global-search')) hideSearch();
    });
  }

  /* -- boot ------------------------------------------------------------- */

  function boot() {
    initTheme();
    buildNav();
    initTargets();
    initSearch();
    if (menuBtn) {
      menuBtn.addEventListener('click', function () {
        const open = !document.body.classList.contains('nav-open');
        document.body.classList.toggle('nav-open', open);
        menuBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
      });
    }
    window.addEventListener('hashchange', route);
    App.reload = function () { route(); refreshStatus(); };
    route();
    refreshStatus();
    startStatusTimer();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();
})();
