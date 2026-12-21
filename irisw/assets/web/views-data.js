/* Views: Messaging, Database, Profile, Media. */
(function () {
  'use strict';
  const V = App.views;

  function pickDb(state, overview) {
    if (state.db && overview[state.db]) return state.db;
    const keys = Object.keys(overview);
    const existing = keys.find(function (k) { return overview[k] && overview[k].exists; });
    return existing || keys[0] || '';
  }

  function renderRowCell(value) {
    if (value === null || value === undefined) return h('span', { class: 'muted', text: 'NULL' });
    if (typeof value === 'string' && value.length > 140) {
      return h('span', { class: 'mono break', title: value, text: value.slice(0, 140) + '... (' + value.length + ' chars)' });
    }
    if (typeof value === 'string' && value.startsWith('0x') && value.length > 20) {
      return h('span', { class: 'mono break', text: value });
    }
    return String(value);
  }

  function snapshotMissingPanel(title, detail, onDone) {
    const btn = h('button', {
      class: 'btn small primary', type: 'button',
      onclick: function () {
        busy(btn, async function () {
          try {
            const r = await apiPost('/api/db/refresh', {});
            const failed = Object.values(r.databases).filter(function (d) { return !d.ok; });
            if (failed.length) failToast(new Error(failed[0].error || 'snapshot refresh failed'), 'db.refresh');
            else toast('Snapshots refreshed', 'ok');
            onDone();
          } catch (err) { failToast(err, 'db.refresh'); }
        });
      },
    }, 'Refresh snapshots');
    return emptyEl(title, detail, btn);
  }

  /* ====================================================================== */
  /* Messaging                                                              */
  /* ====================================================================== */

  V.messaging = {
    title: 'Messaging',
    subtitle: 'Chats, messages, quoted replies, media metadata and calls from snapshots',
    group: 'Data',
    async render(view) {
      clearEl(view);
      const st = {
        tab: 'chats',
        summary: null,
        summaryError: null,
        chatQuery: '',
        chatKind: 'visible',
        chatSort: 'recent',
        chatOffset: 0,
        chatLimit: 40,
        chats: null,
        chatsError: null,
        chatsLoading: false,
        selectedChat: null,
        msgQuery: '',
        msgOrder: 'newest',
        msgStarred: false,
        msgFromMe: '',
        includeText: false,
        msgOffset: 0,
        msgLimit: 30,
        messages: null,
        messagesError: null,
        messagesLoading: false,
        messageDetail: null,
        messageDetailError: null,
        calls: null,
        callsError: null,
      };
      let msgSeq = 0;
      let callsLoaded = false;
      let summaryHost = h('div');
      const bodyHost = h('div');

      function drawSummary() {
        clearEl(summaryHost);
        if (st.summaryError) {
          summaryHost.appendChild(panelEl({ title: 'Messaging summary' },
            st.summaryError.code === 'database_error' || st.summaryError.code === 'snapshot_missing'
              ? snapshotMissingPanel('No msgstore snapshot', 'Copy the databases from the device with root, then the summary loads automatically.', init)
              : errorEl(st.summaryError, init)));
          return;
        }
        const s = st.summary;
        if (!s) return;
        const m = s.messages || {};
        const c = s.chats || {};
        const media = s.media || {};
        const chips = h('div', { class: 'type-chips' },
          (s.message_types || []).map(function (t) { return badge(t.label + ' ' + fmtNum(t.count), t.label.indexOf('type ') === 0 ? '' : 'info'); }));
        summaryHost.appendChild(h('div', { class: 'grid cols-4' },
          statEl('Messages', fmtNum(m.total), fmtNum(m.sent) + ' sent | ' + fmtNum(m.received) + ' received | ' + fmtNum(m.starred) + ' starred'),
          statEl('Chats', fmtNum(c.visible), fmtNum(c.archived) + ' archived | ' + fmtNum(c.hidden) + ' hidden rows'),
          statEl('Media records', fmtNum(media.items), fmtBytes(media.bytes) + ' recorded size'),
          statEl('Quoted / calls', fmtNum(s.quoted_messages) + ' / ' + (s.call_log_rows === null || s.call_log_rows === undefined ? 'n/a' : fmtNum(s.call_log_rows)),
            'Span ' + fmtIsoTime(m.first_message_at) + ' to ' + fmtIsoTime(m.last_message_at))));
        summaryHost.appendChild(panelEl({ title: 'Message types', sub: 'Only labels corroborated on the reference build; other values stay raw integers', flush: true },
          h('div', { class: 'panel-body' }, chips)));
      }

      function drawCalls() {
        clearEl(bodyHost);
        if (!callsLoaded) {
          bodyHost.appendChild(panelEl({ title: 'Call log' }, loadingEl('Loading call_log')));
          return;
        }
        if (st.callsError) {
          const err = st.callsError;
          bodyHost.appendChild(panelEl({ title: 'Call log' },
            err.code === 'database_error' ? snapshotMissingPanel('No msgstore snapshot', 'Refresh snapshots to inspect call_log.', function () { callsLoaded = false; init(); }) : errorEl(err, loadCalls)));
          return;
        }
        const rows = st.calls.calls || [];
        const panel = panelEl({ title: 'Call log', sub: st.calls.available ? fmtNum(st.calls.total) + ' rows in call_log' : 'call_log table is not present in this snapshot', flush: true });
        if (!st.calls.available) panel.appendChild(emptyEl('No call_log table in this msgstore snapshot'));
        else if (!rows.length) panel.appendChild(emptyEl('No call rows'));
        else {
          panel.appendChild(tableEl([
            { key: 'time', label: 'Time', render: function (r) { return fmtIsoTime(r.time); }, className: 'tight' },
            { key: 'name', label: 'Contact', render: function (r) { return h('div', null, h('div', { text: r.name || formatFallback(r.jid) }), h('div', { class: 'sub mono', text: r.jid || '' })); } },
            { key: 'from_me', label: 'Direction', render: function (r) { return r.from_me ? badge('outgoing', 'info') : badge('incoming', ''); } },
            { key: 'video_call', label: 'Type', render: function (r) { return r.video_call ? 'video' : 'voice'; } },
            { key: 'duration_seconds', label: 'Duration', numeric: true, render: function (r) { return fmtDuration(r.duration_seconds); } },
            { key: 'call_result', label: 'Raw result', numeric: true, render: function (r) { return r.call_result === null || r.call_result === undefined ? 'n/a' : String(r.call_result); } },
          ], rows));
        }
        bodyHost.appendChild(panel);
      }

      function formatFallback(jid) {
        if (!jid) return 'unknown';
        return String(jid).split('@')[0];
      }

      function fmtDuration(sec) {
        const n = Number(sec);
        if (!Number.isFinite(n)) return 'n/a';
        const s = Math.max(0, Math.round(n));
        return Math.floor(s / 60) + ':' + (s % 60 < 10 ? '0' : '') + (s % 60);
      }

      async function loadCalls() {
        callsLoaded = true;
        st.callsError = null;
        drawCalls();
        try {
          st.calls = await apiGet('/api/messaging/calls', { limit: 100 });
        } catch (err) {
          st.callsError = err;
        }
        if (!view.isConnected) return;
        if (st.tab === 'calls') drawCalls();
      }

      function drawMessagesPanel() {
        const chat = st.selectedChat;
        const panel = panelEl({
          title: 'Messages: ' + chat.name,
          sub: (chat.jid || 'no jid') + ' | chat id ' + chat.chat_id + (st.messages ? ' | ' + fmtNum(st.messages.total) + ' matching' : ''),
        });
        const includeTextBox = h('input', { type: 'checkbox', checked: !!st.includeText, 'aria-label': 'Show message text' });
        const searchInput = h('input', { type: 'search', placeholder: 'Search snapshot text', value: st.msgQuery, 'aria-label': 'Search messages' });
        searchInput.addEventListener('keydown', function (ev) { if (ev.key === 'Enter') { st.msgQuery = searchInput.value.trim(); st.msgOffset = 0; loadMessages(); } });
        const orderSel = h('select', { 'aria-label': 'Message order' },
          h('option', { value: 'newest', selected: st.msgOrder === 'newest' }, 'newest first'),
          h('option', { value: 'oldest', selected: st.msgOrder === 'oldest' }, 'oldest first'));
        orderSel.addEventListener('change', function () { st.msgOrder = orderSel.value; st.msgOffset = 0; loadMessages(); });
        const dirSel = h('select', { 'aria-label': 'Direction filter' },
          h('option', { value: '', selected: st.msgFromMe === '' }, 'any direction'),
          h('option', { value: '1', selected: st.msgFromMe === '1' }, 'from me'),
          h('option', { value: '0', selected: st.msgFromMe === '0' }, 'from others'));
        dirSel.addEventListener('change', function () { st.msgFromMe = dirSel.value; st.msgOffset = 0; loadMessages(); });
        const starBox = h('input', { type: 'checkbox', checked: st.msgStarred });
        starBox.addEventListener('change', function () { st.msgStarred = starBox.checked; st.msgOffset = 0; loadMessages(); });
        const searchBtn = h('button', { class: 'btn small primary', type: 'button', onclick: function () { st.msgQuery = searchInput.value.trim(); st.msgOffset = 0; loadMessages(); } }, 'Search');
        const resetBtn = h('button', { class: 'btn small ghost', type: 'button', onclick: function () {
          st.msgQuery = ''; st.msgOrder = 'newest'; st.msgStarred = false; st.msgFromMe = ''; st.includeText = false; st.msgOffset = 0; loadMessages();
        } }, 'Reset filters');
        includeTextBox.addEventListener('change', function () { st.includeText = includeTextBox.checked; loadMessages(); });
        panel.appendChild(h('div', { class: 'form-inline', style: { marginBottom: '10px' } },
          fieldEl('Search text', searchInput), fieldEl('Order', orderSel), fieldEl('Direction', dirSel),
          h('label', { class: 'check' }, includeTextBox, 'show message text'),
          h('label', { class: 'check' }, starBox, 'starred only'), searchBtn, resetBtn));

        if (st.messagesLoading) { panel.appendChild(loadingEl('Loading messages')); return panel; }
        if (st.messagesError) {
          panel.appendChild(st.messagesError.code === 'database_error'
            ? snapshotMissingPanel('No msgstore snapshot', 'Refresh snapshots to load messages.', function () { init(); })
            : errorEl(st.messagesError, loadMessages));
          return panel;
        }
        if (!st.messages) { panel.appendChild(emptyEl('No messages loaded yet', 'Press Search to load messages for this chat.')); return panel; }
        const rows = st.messages.messages || [];
        if (!rows.length) {
          panel.appendChild(emptyEl('No messages match these filters', 'Clear the search text or filters and try again.'));
        } else {
          panel.appendChild(tableEl([
            { key: 'id', label: 'ID', numeric: true, className: 'tight' },
            { key: 'time', label: 'Time', render: function (r) { return fmtIsoTime(r.time); }, className: 'tight' },
            { key: 'from_me', label: 'Dir', render: function (r) { return r.from_me ? badge('me', 'info') : badge('other', ''); } },
            { key: 'type_label', label: 'Type', className: 'tight' },
            { key: 'text', label: 'Text', render: function (r) {
                  const text = typeof r.text === 'string' && r.text ? r.text : (r.text && r.text.redacted ? '[text hidden, ' + r.text.length + ' chars]' : (r.has_media ? '[' + r.type_label + ']' : ''));
                return h('div', null,
                  h('div', { class: 'break', text: text || '(empty)' }),
                  h('div', { class: 'sub' }, (r.from_me ? '' : (r.sender_name || '') + '  ') + (r.has_media ? r.media_mime || 'media' : '') + (r.starred ? '  starred' : '')));
              } },
          ], rows, {
            rowKey: function (r) { return r.id; },
            selectedKey: st.messageDetail ? st.messageDetail.id : undefined,
            onRowClick: function (r) { loadMessage(r.id); },
          }));
          panel.appendChild(pagerEl({ total: st.messages.total, limit: st.messages.limit, offset: st.messages.offset, onPage: function (off) { st.msgOffset = off; loadMessages(); } }));
        }
        return panel;
      }

      function drawChats() {
        clearEl(bodyHost);
        const split = h('div', { class: 'split wide-left' });
        const chatSearch = h('input', { type: 'search', placeholder: 'Filter by name or jid', value: st.chatQuery, 'aria-label': 'Filter chats' });
        chatSearch.addEventListener('keydown', function (ev) { if (ev.key === 'Enter') { st.chatQuery = chatSearch.value.trim(); st.chatOffset = 0; loadChats(); } });
        const kindSel = h('select', { 'aria-label': 'Chat kind' },
          [['visible', 'visible'], ['archived', 'archived'], ['unarchived', 'unarchived'], ['groups', 'groups'], ['direct', 'direct'], ['all', 'all (incl. hidden)'], ['hidden', 'hidden only']]
            .map(function (pair) { return h('option', { value: pair[0], selected: st.chatKind === pair[0] }, pair[1]); }));
        kindSel.addEventListener('change', function () { st.chatKind = kindSel.value; st.chatOffset = 0; loadChats(); });
        const sortSel = h('select', { 'aria-label': 'Chat sort' },
          [['recent', 'recent'], ['messages', 'message count'], ['name', 'name'], ['unread', 'unread']]
            .map(function (pair) { return h('option', { value: pair[0], selected: st.chatSort === pair[0] }, pair[1]); }));
        sortSel.addEventListener('change', function () { st.chatSort = sortSel.value; st.chatOffset = 0; loadChats(); });
        const goBtn = h('button', { class: 'btn small primary', type: 'button', onclick: function () { st.chatQuery = chatSearch.value.trim(); st.chatOffset = 0; loadChats(); } }, 'Apply');

        const left = panelEl({ title: 'Chats', sub: st.chats ? fmtNum(st.chats.total) + ' matched' : 'from msgstore snapshot', flush: true });
        left.appendChild(h('div', { class: 'form-inline', style: { padding: '10px 12px', borderBottom: '1px solid var(--line)' } },
          fieldEl('Filter', chatSearch), fieldEl('Kind', kindSel), fieldEl('Sort', sortSel), goBtn));
        if (st.chatsLoading && !st.chats) {
          left.appendChild(loadingEl('Loading chats'));
        } else if (st.chatsError) {
          left.appendChild(st.chatsError.code === 'database_error' || st.chatsError.code === 'snapshot_missing'
            ? snapshotMissingPanel('No msgstore snapshot', 'Refresh snapshots to list chats.', function () { init(); })
            : errorEl(st.chatsError, loadChats));
        } else if (st.chats) {
          const rows = st.chats.chats || [];
          if (!rows.length) {
            left.appendChild(emptyEl('No chats match', 'Change the kind filter or clear the text filter.'));
          } else {
            left.appendChild(tableEl([
              { key: 'name', label: 'Chat', render: function (r) {
                  return h('div', null,
                    h('div', { class: 'row', style: { gap: '5px' } },
                      h('span', { class: 'strong break', text: r.name }),
                      r.unread_count ? badge(String(r.unread_count) + ' unread', 'accent') : null,
                      r.kind === 'group' ? badge('group', '') : (r.kind !== 'direct' ? badge(r.kind, '') : null),
                      r.archived ? badge('archived', 'warn') : null),
                    h('div', { class: 'sub mono truncate', text: r.jid || '' }),
                    h('div', { class: 'sub break', text: r.last_preview ? ((r.last_from_me ? 'You: ' : '') + r.last_preview) : 'no messages' }),
                    h('div', { class: 'sub', text: (r.last_message_at ? fmtIsoTime(r.last_message_at) : '') + ' | ' + fmtNum(r.message_count) + ' msgs' }));
                } },
            ], rows, {
              rowKey: function (r) { return r.chat_id; },
              selectedKey: st.selectedChat ? st.selectedChat.chat_id : undefined,
              onRowClick: function (r) { selectChat(r); },
            }));
            left.appendChild(pagerEl({ total: st.chats.total, limit: st.chats.limit, offset: st.chats.offset, onPage: function (off) { st.chatOffset = off; loadChats(); } }));
          }
        }
        split.appendChild(left);

        const right = h('div', { class: 'stack-cards' });
        if (!st.selectedChat) {
          right.appendChild(panelEl({ title: 'Messages' },
            emptyEl('No chat selected', 'Pick a chat on the left to read its messages from the read-only snapshot. Nothing is sent or modified.')));
        } else {
          right.appendChild(drawMessagesPanel());
          if (st.messageDetailError) {
            right.appendChild(panelEl({ title: 'Message detail' }, errorEl(st.messageDetailError)));
          } else if (st.messageDetail) {
            right.appendChild(panelEl({ title: 'Message detail', sub: 'snapshot ' + ((st.messageDetail.freshness && st.messageDetail.freshness.freshness) || 'unknown') + ' | id ' + st.messageDetail.id + ' | ' + st.messageDetail.type_label + (st.messageDetail.quoted ? ' | has quoted reply' : '') + (st.messageDetail.media ? ' | has media record' : ''),
              actions: h('button', { class: 'btn small ghost', type: 'button', onclick: function () { st.messageDetail = null; drawChats(); } }, 'Close') },
              dataView(st.messageDetail, { depth: 2 })));
          }
        }
        split.appendChild(right);
        bodyHost.appendChild(split);
      }

      function drawTabs() {
        const counts = st.summary ? { chats: (st.summary.chats || {}).visible, calls: st.summary.call_log_rows } : {};
        const tabsHost = h('div', { class: 'panel', style: { marginBottom: '12px' } },
          tabsEl([{ id: 'chats', label: 'Chats', count: counts.chats }, { id: 'calls', label: 'Calls', count: counts.calls }], st.tab, function (id) {
            st.tab = id;
            if (id === 'calls' && !callsLoaded) loadCalls();
            else if (id === 'calls') drawCalls();
            else drawChats();
          }));
        return tabsHost;
      }

      let tabsHost = h('div');
      function redrawTabs() {
        clearEl(tabsHost);
        tabsHost.appendChild(drawTabs());
      }

      async function init() {
        clearEl(view);
        view.appendChild(loadingEl('Loading messaging summary'));
        st.summaryError = null;
        try {
          st.summary = await apiGet('/api/messaging/summary');
        } catch (err) {
          st.summaryError = err;
          st.summary = null;
        }
        if (!view.isConnected) return;
        clearEl(view);
        summaryHost = h('div');
        view.appendChild(summaryHost);
        view.appendChild(tabsHost);
        view.appendChild(bodyHost);
        drawSummary();
        redrawTabs();
        if (st.summaryError) {
          clearEl(bodyHost);
          return;
        }
        drawChats();
        await loadChats();
        if (App.state.pendingChat) {
          const pc = App.state.pendingChat;
          App.state.pendingChat = null;
          st.tab = 'chats';
          st.selectedChat = { chat_id: pc.chat_id, jid: pc.jid, name: pc.name || formatFallback(pc.jid), kind: pc.kind || 'direct' };
          st.chatQuery = pc.jid || '';
          st.chatKind = 'all';
          redrawTabs();
          loadChats();
          loadMessages();
        }
      }

      async function loadChats() {
        if (st.summaryError) return;
        st.chatsLoading = true;
        st.chatsError = null;
        if (st.tab === 'chats') drawChats();
        try {
          const r = await apiGet('/api/messaging/chats', {
            q: st.chatQuery, kind: st.chatKind, sort: st.chatSort, limit: st.chatLimit, offset: st.chatOffset,
          });
          st.chats = r;
          if (st.selectedChat) {
            const fresh = (r.chats || []).find(function (c) { return c.chat_id === st.selectedChat.chat_id; });
            if (fresh) st.selectedChat = Object.assign({}, st.selectedChat, fresh);
          }
        } catch (err) {
          st.chatsError = err;
        }
        st.chatsLoading = false;
        if (!view.isConnected) return;
        if (st.tab === 'chats') drawChats();
      }

      function selectChat(chat) {
        st.selectedChat = chat;
        st.messageDetail = null;
        st.messageDetailError = null;
        st.messages = null;
        st.messagesError = null;
        st.msgQuery = '';
        st.msgOrder = 'newest';
        st.msgStarred = false;
        st.msgFromMe = '';
        st.msgOffset = 0;
        drawChats();
        loadMessages();
      }

      async function loadMessages() {
        const chat = st.selectedChat;
        if (!chat) return;
        const seq = ++msgSeq;
        st.messagesLoading = true;
        st.messagesError = null;
        drawChats();
        try {
          const r = await apiGet('/api/messaging/messages', {
            chat_id: chat.chat_id, q: st.msgQuery, order: st.msgOrder, limit: st.msgLimit, offset: st.msgOffset,
            starred: st.msgStarred ? '1' : '',
            from_me: st.msgFromMe,
            include_text: st.includeText ? '1' : '',
          });
          if (seq !== msgSeq) return;
          st.messages = r;
        } catch (err) {
          if (seq !== msgSeq) return;
          st.messagesError = err;
        }
        if (seq !== msgSeq) return;
        st.messagesLoading = false;
        if (!view.isConnected) return;
        if (st.tab === 'chats') drawChats();
      }

      async function loadMessage(id) {
        st.messageDetailError = null;
        try {
          st.messageDetail = await apiGet('/api/messaging/message', { id: id, include_text: st.includeText ? '1' : '' });
        } catch (err) {
          st.messageDetail = null;
          st.messageDetailError = err;
          failToast(err, 'messaging.message');
        }
        if (!view.isConnected) return;
        if (st.tab === 'chats') drawChats();
      }

      App.stopPoll = null;
      await init();
    },
  };

  /* ====================================================================== */
  /* Database                                                               */
  /* ====================================================================== */

  V.database = {
    title: 'Database',
    subtitle: 'Read-only browser for root-copied msgstore and wa snapshots',
    group: 'Data',
    async render(view) {
      clearEl(view);
      const st = {
        overview: null,
        db: 'msgstore',
        tables: null,
        tablesError: null,
        schema: null,
        schemaError: null,
        page: null,
        pageError: null,
        pageLoading: false,
        pageLimit: 50,
        pageOffset: 0,
        pageOrder: '',
        pageDesc: true,
        sql: 'SELECT name FROM sqlite_master WHERE type = \'table\' ORDER BY name',
        sqlResult: null,
        sqlError: null,
        sqlRunning: false,
      };
      let coreSeq = 0;

      async function init() {
        clearEl(view);
        view.appendChild(loadingEl('Reading snapshot overview'));
        st.overview = null;
        try {
          st.overview = await apiGet('/api/db/overview');
        } catch (err) {
          if (!view.isConnected) return;
          clearEl(view);
          view.appendChild(panelEl({ title: 'Snapshots' }, errorEl(err, init)));
          return;
        }
        if (!view.isConnected) return;
        st.db = pickDb(st, st.overview);
        draw();
        if (st.db && st.overview[st.db] && st.overview[st.db].exists) await loadTables(st.db);
        else draw();
      }

      async function refreshSnapshots(btn, database) {
        await busy(btn, async function () {
          try {
            const r = await apiPost('/api/db/refresh', database ? { database: database } : {});
            const failed = Object.values(r.databases).filter(function (d) { return !d.ok; });
            if (failed.length) failToast(new Error(failed[0].error || 'refresh failed'), 'db.refresh');
            else toast('Snapshots refreshed', 'ok');
            st.tables = null; st.schema = null; st.page = null; st.pageError = null; st.tablesError = null; st.schemaError = null;
            await init();
          } catch (err) { failToast(err, 'db.refresh'); }
        });
      }

      async function loadTables(db) {
        const seq = ++coreSeq;
        st.tables = null;
        st.tablesError = null;
        st.schema = null; st.schemaError = null; st.page = null; st.pageError = null;
        draw();
        try {
          const r = await apiGet('/api/db/tables', { database: db });
          if (seq !== coreSeq) return;
          st.tables = r.tables || [];
        } catch (err) {
          if (seq !== coreSeq) return;
          st.tablesError = err;
        }
        if (!view.isConnected || seq !== coreSeq) return;
        draw();
      }

      async function selectTable(table) {
        const db = st.db;
        const seq = ++coreSeq;
        st.schema = null; st.schemaError = null; st.page = null; st.pageError = null;
        st.pageOffset = 0; st.pageOrder = ''; st.pageDesc = true;
        st.activeTable = table;
        draw();
        try {
          const [schemaRes, pageRes] = await Promise.all([
            apiGet('/api/db/schema', { database: db, table: table }),
            apiPost('/api/db/page', { database: db, table: table, limit: st.pageLimit, offset: 0 }),
          ]);
          if (seq !== coreSeq) return;
          st.schema = schemaRes;
          st.page = pageRes;
        } catch (err) {
          if (seq !== coreSeq) return;
          if (st.schema && !st.page) st.pageError = err;
          else st.schemaError = err;
        }
        if (!view.isConnected || seq !== coreSeq) return;
        draw();
      }

      async function loadPage() {
        const db = st.db;
        const table = st.activeTable;
        if (!table) return;
        const seq = ++coreSeq;
        st.pageLoading = true;
        st.pageError = null;
        draw();
        try {
          const r = await apiPost('/api/db/page', {
            database: db, table: table, limit: st.pageLimit, offset: st.pageOffset,
            order_by: st.pageOrder || undefined, descending: st.pageDesc,
          });
          if (seq !== coreSeq) return;
          st.page = r;
        } catch (err) {
          if (seq !== coreSeq) return;
          st.pageError = err;
        }
        if (!view.isConnected || seq !== coreSeq) return;
        st.pageLoading = false;
        draw();
      }

      async function runQuery() {
        st.sqlRunning = true;
        st.sqlError = null;
        draw();
        try {
          st.sqlResult = await apiPost('/api/db/query', { database: st.db, sql: st.sql, limit: 200, timeout_ms: 4000 });
        } catch (err) {
          st.sqlResult = null;
          st.sqlError = err;
        }
        if (!view.isConnected) return;
        st.sqlRunning = false;
        draw();
      }

      function draw() {
        clearEl(view);
        const ov = st.overview;
        if (!ov) return;
        const keys = Object.keys(ov);

        const dbButtons = h('div', { class: 'btn-row' });
        keys.forEach(function (key) {
          const entry = ov[key];
          const btn = h('button', {
            class: 'btn small' + (st.db === key ? ' active' : ''), type: 'button',
            onclick: function () {
              if (st.db === key) return;
              st.db = key;
              st.activeTable = null; st.tables = null; st.tablesError = null; st.schema = null; st.page = null; st.pageError = null; st.schemaError = null;
              st.sqlResult = null; st.sqlError = null;
              draw();
              if (entry.exists) loadTables(key);
            },
          }, key + '  ' + (entry.exists ? fmtBytes(entry.snapshot.size_bytes) : 'missing'), ' ', entry.exists ? badge('ready', 'ok') : badge('missing', 'warn'));
          dbButtons.appendChild(btn);
        });
        const refreshAllBtn = h('button', { class: 'btn small primary', type: 'button', onclick: function () { refreshSnapshots(refreshAllBtn, null); } }, 'Refresh all snapshots');
        view.appendChild(panelEl({
          title: 'Snapshots',
          sub: 'Read-only copies. Every connection runs with PRAGMA query_only=ON and a SQLite authorizer that denies writes, ATTACH and non-whitelisted PRAGMAs.',
          actions: refreshAllBtn,
        }, dbButtons,
          h('div', { class: 'footer-note', text: 'Snapshot files: ' + keys.map(function (k) { return ov[k].snapshot.path; }).join('   ') })));

        const entry = st.db ? ov[st.db] : null;
        if (!entry) return;
        if (!entry.exists) {
          const btn = h('button', { class: 'btn small primary', type: 'button', onclick: function () { refreshSnapshots(btn, st.db); } }, 'Copy ' + st.db + ' from device');
          view.appendChild(panelEl({ title: st.db }, emptyEl('Snapshot not collected', 'The working copy is missing. Root copy reads ' + (st.db === 'msgstore' ? 'msgstore.db' : 'wa.db') + ' with its WAL and SHM files and hands it to this process.', btn)));
          return;
        }
        const stats = entry.stats;
        if (entry.error) view.appendChild(issueNote('Stats failed: ' + entry.error, 'bad'));
        if (stats) {
          const counts = stats.key_counts || {};
          view.appendChild(h('div', { class: 'grid cols-auto summary-strip' },
            statEl('Size', fmtBytes(stats.snapshot.size_bytes), 'snapshot copied ' + fmtEpochSec(stats.snapshot.mtime)),
            statEl('Tables', fmtNum(stats.table_count), 'user tables and views'),
            statEl('Page size / count', fmtNum((stats.pragmas || {}).page_size) + ' B', fmtNum((stats.pragmas || {}).page_count) + ' pages | user_version ' + (stats.pragmas || {}).user_version),
            statEl('SQLite encoding', String((stats.pragmas || {}).encoding), 'read_only = ' + String(stats.read_only)),
            Object.keys(counts).slice(0, 4).map(function (k) { return statEl(k, fmtNum(counts[k]), 'rows'); })));
        }

        const left = h('div', { class: 'stack-cards' });
        const right = h('div', { class: 'stack-cards' });
        const tablesPanel = panelEl({ title: 'Tables', sub: st.tables ? st.tables.length + ' entries' : '', flush: true });
        if (st.tablesError) tablesPanel.appendChild(errorEl(st.tablesError, function () { loadTables(st.db); }));
        else if (!st.tables) tablesPanel.appendChild(loadingEl('Listing tables'));
        else if (!st.tables.length) tablesPanel.appendChild(emptyEl('No tables'));
        else {
          tablesPanel.appendChild(tableEl([
            { key: 'name', label: 'Name', className: 'mono break' },
            { key: 'type', label: 'Type', render: function (r) { return badge(r.type, r.type === 'table' ? '' : 'info'); } },
          ], st.tables, {
            rowKey: function (r) { return r.name; },
            selectedKey: st.activeTable,
            onRowClick: function (r) { selectTable(r.name); },
            maxHeight: '420px',
          }));
        }
        left.appendChild(tablesPanel);

        if (!st.activeTable) {
          right.appendChild(panelEl({ title: 'Table browser' }, emptyEl('No table selected', 'Select a table on the left to read its schema and rows, one page at a time.')));
        } else {
          const schemaPanel = panelEl({ title: 'Schema: ' + st.activeTable, sub: st.schema ? st.schema.columns.length + ' columns' : '', flush: true });
          if (st.schemaError) schemaPanel.appendChild(errorEl(st.schemaError, function () { selectTable(st.activeTable); }));
          else if (!st.schema) schemaPanel.appendChild(loadingEl('Reading schema'));
          else {
            schemaPanel.appendChild(tableEl([
              { key: 'name', label: 'Column', className: 'mono' },
              { key: 'type', label: 'Declared type', className: 'mono' },
              { key: 'pk', label: 'PK', render: function (r) { return r.pk ? badge('pk', 'accent') : ''; } },
              { key: 'notnull', label: 'Not null', render: function (r) { return r.notnull ? 'yes' : 'no'; } },
            ], st.schema.columns));
          }
          right.appendChild(schemaPanel);

          const pagePanel = panelEl({ title: 'Rows', sub: st.page ? fmtNum(st.page.total) + ' total' : '', flush: true });
          const limitSel = h('select', { 'aria-label': 'Rows per page' },
            [25, 50, 100, 200].map(function (n) { return h('option', { value: String(n), selected: st.pageLimit === n }, String(n) + ' rows'); }));
          const orderSel = h('select', { 'aria-label': 'Order column' },
            h('option', { value: '', selected: !st.pageOrder }, 'no explicit order'),
            (st.schema ? st.schema.columns : []).map(function (c) { return h('option', { value: c.name, selected: st.pageOrder === c.name }, 'order by ' + c.name); }));
          const descBox = h('input', { type: 'checkbox', checked: st.pageDesc, 'aria-label': 'Descending' });
          const applyBtn = h('button', { class: 'btn small', type: 'button', onclick: function () {
            st.pageLimit = parseInt(limitSel.value, 10) || 50;
            st.pageOrder = orderSel.value;
            st.pageDesc = descBox.checked;
            st.pageOffset = 0;
            loadPage();
          } }, 'Apply');
          pagePanel.appendChild(h('div', { class: 'form-inline', style: { padding: '10px 12px', borderBottom: '1px solid var(--line)' } },
            fieldEl('Per page', limitSel), fieldEl('Order', orderSel), h('label', { class: 'check' }, descBox, 'descending'), applyBtn));
          if (st.pageError) pagePanel.appendChild(errorEl(st.pageError, loadPage));
          else if (st.pageLoading) pagePanel.appendChild(loadingEl('Loading rows'));
          else if (!st.page) pagePanel.appendChild(loadingEl('Loading rows'));
          else {
            const cols = (st.page.columns || []).map(function (name) {
              return { key: name, label: name, className: 'mono', render: function (r) { return renderRowCell(r[name]); } };
            });
            pagePanel.appendChild(cols.length
              ? tableEl(cols, st.page.rows || [], { maxHeight: '360px' })
              : emptyEl('No columns'));
            pagePanel.appendChild(pagerEl({
              total: st.page.total, limit: st.page.limit, offset: st.page.offset,
              onPage: function (off) { st.pageOffset = off; loadPage(); },
            }));
          }
          right.appendChild(pagePanel);
        }

        view.appendChild(h('div', { class: 'split' }, left, right));

        const sqlArea = h('textarea', { class: 'code', rows: 4, spellcheck: 'false', value: st.sql, 'aria-label': 'SQL query' });
        sqlArea.addEventListener('input', function () { st.sql = sqlArea.value; });
        sqlArea.addEventListener('keydown', function (ev) {
          if (ev.key === 'Enter' && (ev.ctrlKey || ev.metaKey)) { ev.preventDefault(); runQuery(); }
        });
        const runBtn = h('button', { class: 'btn small primary', type: 'button', disabled: st.sqlRunning, onclick: runQuery }, st.sqlRunning ? 'Running...' : 'Run query (Ctrl+Enter)');
        const sampleQueries = h('div', { class: 'btn-row' });
        const samples = [
          ['Tables', "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"],
          ['Message counts by type', 'SELECT message_type, COUNT(*) AS n FROM message GROUP BY message_type ORDER BY n DESC'],
          ['Chats visible', 'SELECT COUNT(*) AS visible FROM chat WHERE hidden = 0'],
        ];
        samples.forEach(function (pair) {
          sampleQueries.appendChild(h('button', { class: 'btn small ghost', type: 'button', onclick: function () { st.sql = pair[1]; draw(); } }, pair[0]));
        });
        const sqlPanel = panelEl({
          title: 'SQL console',
          sub: 'One statement per run, capped at 200 rows and 4 s. Writes, DDL, ATTACH and unknown PRAGMAs are rejected by the authorizer.',
        },
          h('div', { class: 'row', style: { marginBottom: '8px' } }, h('span', { class: 'micro', text: 'Samples' }), sampleQueries),
          sqlArea,
          h('div', { class: 'row', style: { marginTop: '8px' } }, runBtn,
            h('span', { class: 'muted small', text: 'Database: ' + st.db })),
          st.sqlError ? h('div', { style: { marginTop: '8px' } }, errorEl(st.sqlError)) : null,
          st.sqlResult ? h('div', { style: { marginTop: '10px' } },
            h('div', { class: 'row', style: { marginBottom: '6px' } },
              badge(st.sqlResult.row_count + ' rows', st.sqlResult.truncated ? 'warn' : 'ok'),
              st.sqlResult.truncated ? badge('truncated at ' + st.sqlResult.limit, 'warn') : null,
              copyBtn(function () { return JSON.stringify(st.sqlResult.rows, null, 2); }, 'Copy rows JSON')),
            st.sqlResult.columns && st.sqlResult.columns.length
              ? tableEl(st.sqlResult.columns.map(function (name, idx) {
                  return { key: String(idx), label: name, className: 'mono', render: function (r) { return renderRowCell(r[idx]); } };
                }), st.sqlResult.rows || [], { maxHeight: '360px' })
              : h('div', { class: 'muted small', text: 'Statement returned no result columns.' })) : null);
        view.appendChild(sqlPanel);
      }

      App.stopPoll = null;
      await init();
    },
  };

  /* ====================================================================== */
  /* Profile                                                                */
  /* ====================================================================== */

  V.profile = {
    title: 'Profile',
    subtitle: 'Own account preferences, contacts and per-JID cards',
    group: 'Data',
    async render(view) {
      clearEl(view);
      const st = {
        own: null, ownError: null, ownLoading: true, ownTab: 'fields',
        contacts: null, contactsError: null, contactsLoading: false,
        contactQuery: '', onlyWhatsapp: false,
        cardJid: '', card: null, cardError: null, cardLoading: false,
      };
      const ownHost = h('div');
      const contactsHost = h('div');
      const cardHost = h('div');

      function drawOwn() {
        clearEl(ownHost);
        const refreshBtn = h('button', { class: 'btn small', type: 'button', onclick: function () { loadOwn(); } }, 'Refresh');
        if (st.ownLoading && !st.own) {
          ownHost.appendChild(panelEl({ title: 'Own profile' }, loadingEl('Reading preferences and snapshots')));
          return;
        }
        if (st.ownError) {
          ownHost.appendChild(panelEl({ title: 'Own profile', actions: refreshBtn }, errorEl(st.ownError, loadOwn)));
          return;
        }
        const own = st.own;
        const account = own.account || {};
        const panel = panelEl({
          title: 'Own profile',
          sub: 'Selected identity keys from ' + own.prefs_file + ' (' + (own.prefs_source || 'unknown source') + ')',
          actions: refreshBtn,
        });
        if (own.prefs_error) panel.appendChild(issueNote(own.prefs_error, 'bad'));
        else if (!own.account_xml) panel.appendChild(issueNote('Preferences XML not readable: run with root access, or pass --prefs <file> for offline use.', ''));
        panel.appendChild(tabsEl([
          { id: 'fields', label: 'Fields' },
          { id: 'json', label: 'JSON' },
          { id: 'xml', label: 'XML' },
        ], st.ownTab, function (id) { st.ownTab = id; drawOwn(); }));
        const body = h('div', { style: { marginTop: '10px' } });
        if (st.ownTab === 'fields') {
          const activity = own.activity || {};
          const contactsStats = own.contacts || {};
          body.appendChild(defsEl([
            ['prefs source', own.prefs_source || 'n/a'],
            ['prefs keys', fmtNum(own.prefs_key_count)],
            ['self_lid', h('span', { class: 'mono break', text: account.self_lid || 'n/a' })],
            ['registration_jid', h('span', { class: 'mono break', text: account.registration_jid || 'n/a' })],
            ['self_user_name', account.self_user_name || 'n/a'],
            ['country_code', account.country_code || 'n/a'],
            ['status_text', account.status_text || 'n/a'],
            ['about_text', account.about_text || 'n/a'],
            ['avatars dir entries', own.avatars_dir_count === null || own.avatars_dir_count === undefined ? 'n/a' : fmtNum(own.avatars_dir_count)],
            ['wa_contacts', own.snapshots && own.snapshots.wa && !contactsStats.error ? fmtNum(contactsStats.total) + ' total | ' + fmtNum(contactsStats.whatsapp_users) + ' WhatsApp | ' + fmtNum(contactsStats.business) + ' business' : (contactsStats.error || 'wa snapshot not collected')],
            ['contact book', own.contact_book ? fmtNum(own.contact_book.total) + ' rows | ' + fmtNum(own.contact_book.named) + ' named | ' + fmtNum(own.contact_book.verified_names) + ' verified names | ' + fmtNum(own.contact_book.lid_display_names) + ' LID display names' : 'not loaded'],
            ['own activity', own.snapshots && own.snapshots.msgstore && !activity.error ? fmtNum(activity.sent) + ' sent | ' + fmtNum(activity.received) + ' received | ' + fmtNum(activity.visible_chats) + ' visible chats | span ' + fmtIsoTime(activity.first_timestamp ? new Date(activity.first_timestamp).toISOString() : null) + ' to ' + fmtIsoTime(activity.last_timestamp ? new Date(activity.last_timestamp).toISOString() : null) : (activity.error || 'msgstore snapshot not collected')],
          ]));
        } else if (st.ownTab === 'json') {
          body.appendChild(dataView(own, { depth: 2 }));
        } else {
          body.appendChild(own.account_xml
            ? dataView(own.account_xml, { lang: 'xml', raw: own.account_xml, tree: false })
            : emptyEl('No XML to show', 'The account XML view is synthesized from the identity keys present in preferences.'));
        }
        panel.appendChild(body);
        ownHost.appendChild(panel);
      }

      function drawContacts() {
        clearEl(contactsHost);
        const qInput = h('input', { type: 'search', placeholder: 'Name, number or jid', value: st.contactQuery, 'aria-label': 'Contact search' });
        qInput.addEventListener('keydown', function (ev) { if (ev.key === 'Enter') { st.contactQuery = qInput.value.trim(); loadContacts(); } });
        const waBox = h('input', { type: 'checkbox', checked: st.onlyWhatsapp });
        const btn = h('button', { class: 'btn small primary', type: 'button', onclick: function () { st.contactQuery = qInput.value.trim(); st.onlyWhatsapp = waBox.checked; loadContacts(); } }, 'Search contacts');
        const panel = panelEl({ title: 'Contacts', sub: st.contacts ? fmtNum(st.contacts.count) + ' shown' : 'from wa_contacts, wa_vnames and lid_display_name' });
        panel.appendChild(h('div', { class: 'form-inline', style: { marginBottom: '10px' } },
          fieldEl('Query', qInput), h('label', { class: 'check' }, waBox, 'WhatsApp users only'), btn));
        if (st.contactsLoading) panel.appendChild(loadingEl('Searching contacts'));
        else if (st.contactsError) panel.appendChild(errorEl(st.contactsError, loadContacts));
        else if (!st.contacts) panel.appendChild(emptyEl('Search the contact book', 'Type part of a name or a number, or leave empty and press Search to list the first rows.'));
        else if (!st.contacts.contacts.length) panel.appendChild(emptyEl('No contacts matched', 'Try a shorter query or clear the WhatsApp-only filter.'));
        else {
          panel.appendChild(tableEl([
            { key: 'name', label: 'Name', render: function (r) { return h('span', { class: 'strong', text: r.name || '' }); } },
            { key: 'number', label: 'Number', className: 'mono tight' },
            { key: 'jid', label: 'JID', className: 'mono break' },
            { key: 'is_whatsapp_user', label: 'WA', render: function (r) { return r.is_whatsapp_user ? badge('wa', 'ok') : ''; } },
            { key: 'is_business', label: 'Business', render: function (r) { return r.is_business ? badge('business', 'info') : ''; } },
          ], st.contacts.contacts, {
            rowKey: function (r) { return r.jid; },
            selectedKey: st.cardJid,
            onRowClick: function (r) { lookup(r.jid); },
          }));
        }
        panel.appendChild(h('div', { class: 'footer-note', text: 'Limit ' + (st.contacts ? st.contacts.limit : 50) + ' rows. Names come from synced contacts, verified business names and LID display names.' }));
        contactsHost.appendChild(panel);
      }

      function drawCard() {
        clearEl(cardHost);
        const jidInput = h('input', { type: 'text', placeholder: '123456...@g.us or 1555...@s.whatsapp.net', value: st.cardJid, spellcheck: 'false', style: { flex: '1 1 280px' }, 'aria-label': 'JID lookup' });
        jidInput.addEventListener('keydown', function (ev) { if (ev.key === 'Enter') { lookup(jidInput.value.trim()); } });
        const btn = h('button', { class: 'btn small primary', type: 'button', onclick: function () { lookup(jidInput.value.trim()); } }, 'Look up JID');
        const panel = panelEl({ title: 'Contact card', sub: 'Direct contacts, groups and broadcasts by JID' });
        panel.appendChild(h('div', { class: 'form-inline', style: { marginBottom: '10px' } }, fieldEl('JID', jidInput), btn));
        if (st.cardLoading) panel.appendChild(loadingEl('Looking up ' + st.cardJid));
        else if (st.cardError) panel.appendChild(errorEl(st.cardError, function () { lookup(st.cardJid); }));
        else if (!st.card) panel.appendChild(emptyEl('No JID looked up', 'Enter a full JID or select a contact above. The card combines the contact book, wa_contacts, chat row, group description, media-free message counts and call totals.'));
        else {
          const c = st.card;
          const identity = c.identity || {};
          const wa = c.wa_contact;
          const chat = c.chat || c.group;
          const stats = c.message_stats;
          const out = [];
          out.push(h('div', { class: 'row', style: { marginBottom: '10px' } },
            badge(c.kind, c.kind === 'group' ? 'info' : 'accent'),
            badge(identity.found ? 'found in contact book' : 'not in contact book', identity.found ? 'ok' : 'warn'),
            identity.is_whatsapp_user ? badge('WhatsApp user', 'ok') : null,
            identity.is_business ? badge('business', 'info') : null,
            identity.verified_name ? badge('verified name', 'accent') : null));
          out.push(h('div', { class: 'micro', style: { marginBottom: '4px' }, text: 'Identity' }));
          out.push(defsEl([
            ['jid', h('span', { class: 'mono break', text: c.jid })],
            ['name', identity.name || 'n/a'],
            ['name source', identity.name_source || 'n/a'],
            ['number', identity.number || (wa && wa.number) || 'n/a'],
            ['profile name', identity.profile_name || 'n/a'],
            ['status', identity.status || 'n/a'],
            ['server', identity.server || 'n/a'],
          ]));
          if (wa) {
            out.push(h('div', { class: 'micro', style: { margin: '10px 0 4px' }, text: 'wa_contacts row' }));
            out.push(defsEl([
              ['wa_name', wa.wa_name || 'n/a'],
              ['display_name', wa.display_name || 'n/a'],
              ['given_name', wa.given_name || 'n/a'],
              ['family_name', wa.family_name || 'n/a'],
              ['nickname', wa.nickname || 'n/a'],
              ['is_whatsapp_user', wa.is_whatsapp_user ? 'yes' : 'no'],
              ['is_business_synced', wa.is_business_synced ? 'yes' : 'no'],
              ['is_contact_synced', wa.is_contact_synced ? 'yes' : 'no'],
              ['is_starred', wa.is_starred ? 'yes' : 'no'],
              ['is_spam_reported', wa.is_spam_reported ? 'yes' : 'no'],
            ]));
          }
          if (c.kind === 'group' && c.group) {
            out.push(h('div', { class: 'micro', style: { margin: '10px 0 4px' }, text: 'Group' }));
            out.push(defsEl([
              ['subject', c.group.subject || 'n/a'],
              ['chat id', String(c.group.chat_id)],
              ['members', c.group_members === null || c.group_members === undefined ? 'n/a' : fmtNum(c.group_members)],
              ['description', (c.description || 'n/a')],
              ['hidden / archived', (c.group.hidden ? 'hidden' : 'visible') + ' / ' + (c.group.archived ? 'archived' : 'not archived')],
              ['messages', stats && !stats.error ? fmtNum(stats.messages) + ' total | ' + fmtNum(stats.sent) + ' sent by me' : (stats && stats.error) || 'n/a'],
            ]));
          } else if (chat) {
            out.push(h('div', { class: 'micro', style: { margin: '10px 0 4px' }, text: 'Chat' }));
            out.push(defsEl([
              ['chat id', String(chat.chat_id)],
              ['subject', chat.subject || 'n/a'],
              ['hidden / archived', (chat.hidden ? 'hidden' : 'visible') + ' / ' + (chat.archived ? 'archived' : 'not archived')],
              ['unread', fmtNum(chat.unseen_message_count)],
              ['sort timestamp', fmtMs(chat.sort_timestamp)],
              ['messages', stats && !stats.error ? fmtNum(stats.messages) + ' total | ' + fmtNum(stats.sent) + ' sent by me' : (stats && stats.error) || 'n/a'],
            ]));
          }
          out.push(h('div', { style: { marginTop: '10px' } }, h('details', null, h('summary', { class: 'small muted', text: 'Full card JSON' }), dataView(c, { depth: 2 }))));
          for (const node of out) panel.appendChild(node);
        }
        cardHost.appendChild(panel);
      }

      async function loadOwn() {
        st.ownLoading = true;
        st.ownError = null;
        drawOwn();
        try {
          st.own = await apiGet('/api/profile/own');
        } catch (err) {
          st.ownError = err;
        }
        if (!view.isConnected) return;
        st.ownLoading = false;
        drawOwn();
      }

      async function loadContacts() {
        st.contactsLoading = true;
        st.contactsError = null;
        drawContacts();
        try {
          st.contacts = await apiGet('/api/profile/contacts', { q: st.contactQuery, limit: 50, only_whatsapp: st.onlyWhatsapp ? '1' : '' });
        } catch (err) {
          st.contactsError = err;
        }
        if (!view.isConnected) return;
        st.contactsLoading = false;
        drawContacts();
      }

      async function lookup(jid) {
        if (!jid) { toast('Enter a JID to look up', 'bad'); return; }
        st.cardJid = jid;
        st.cardLoading = true;
        st.cardError = null;
        drawCard();
        drawContacts();
        try {
          st.card = await apiGet('/api/profile/contact', { jid: jid });
        } catch (err) {
          st.card = null;
          st.cardError = err;
        }
        if (!view.isConnected) return;
        st.cardLoading = false;
        drawCard();
        drawContacts();
      }

      view.appendChild(ownHost);
      view.appendChild(contactsHost);
      view.appendChild(cardHost);
      drawOwn();
      drawContacts();
      drawCard();
      await loadOwn();
      if (App.state.pendingContact) {
        const jid = App.state.pendingContact;
        App.state.pendingContact = null;
        await lookup(jid);
      }
      drawOwn();
    },
  };

  /* ====================================================================== */
  /* Media                                                                  */
  /* ====================================================================== */

  V.media = {
    title: 'Media',
    subtitle: 'Exported media directories, hex previews and msgstore media records',
    group: 'Data',
    async render(view) {
      clearEl(view);
      const st = {
        summary: null, dirs: null, initError: null,
        tab: 'files',
        category: null,
        files: null, filesError: null, filesLoading: false,
        fileQuery: '', fileSort: 'name', fileOffset: 0, fileLimit: 100,
        hex: null, hexError: null, hexPath: null,
        recQuery: '', recMime: '', recLimit: 60, recOffset: 0,
        records: null, recordsError: null, recordsLoading: false, recordDetail: null,
      };
      let filesSeq = 0;
      const topHost = h('div');
      const bodyHost = h('div');

      async function init() {
        clearEl(view);
        view.appendChild(loadingEl('Reading media directories and msgstore media records'));
        const res = await Promise.allSettled([apiGet('/api/media/summary'), apiGet('/api/media/directories')]);
        if (!view.isConnected) return;
        st.summary = res[0].status === 'fulfilled' ? res[0].value : null;
        st.initError = res[0].status === 'rejected' ? res[0].reason : null;
        if (res[1].status === 'fulfilled') {
          st.dirs = res[1].value;
        } else {
          st.dirs = { available: false, error: errMessage(res[1].reason), directories: [] };
        }
        clearEl(view);
        view.appendChild(topHost);
        view.appendChild(bodyHost);
        drawTop();
        if (st.tab === 'records') {
          if (!st.records && !st.recordsLoading) loadRecords();
          else drawBody();
        } else {
          const cats = (st.dirs.directories || []).filter(function (d) { return d.file_count > 0; });
          if (!st.category && cats.length) {
            st.category = cats[0].name;
            loadFiles();
          } else drawBody();
        }
      }

      function drawTop() {
        clearEl(topHost);
        const s = st.summary;
        const dirs = st.dirs;
        topHost.appendChild(h('div', { class: 'grid cols-auto summary-strip' },
          statEl('Media directory', dirs && dirs.available ? fmtNum(dirs.total_files) : 'unavailable',
            dirs && dirs.available ? fmtBytes(dirs.total_bytes) + ' across ' + dirs.directories.length + ' categories | scanned in ' + fmtSeconds(dirs.scan_seconds || 0) : (dirs ? dirs.error || 'not readable' : ''),
            dirs && dirs.available ? 'ok' : 'warn'),
          statEl('DB media records', s && s.records && !s.records.error ? fmtNum(s.records.items) : 'n/a',
            s && s.records && !s.records.error ? fmtBytes(s.records.bytes) + ' recorded file size' : (st.initError ? errMessage(st.initError) : 'msgstore snapshot not collected'), s && s.records && !s.records.error ? 'ok' : 'warn'),
          statEl('MIME kinds', s && s.records && s.records.by_mime ? String(s.records.by_mime.length) : 'n/a', 'top MIME types in message_media'),
          statEl('Root', dirs ? dirs.media_root : 'n/a', 'read directly by the backend user')));
        topHost.appendChild(panelEl({ flush: true },
          tabsEl([{ id: 'files', label: 'Files on disk' }, { id: 'records', label: 'Database media records' }], st.tab, function (id) {
            st.tab = id;
            drawBody();
            if (id === 'records' && !st.records && !st.recordsLoading) loadRecords();
            if (id === 'files' && st.category && !st.files && !st.filesLoading) loadFiles();
          })));
      }

      function drawHex() {
        if (st.hexError) return panelEl({ title: 'Hex preview' }, errorEl(st.hexError));
        if (!st.hex) return null;
        const hx = st.hex;
        const rows = hx.lines.map(function (l) {
          return h('tr', null,
            h('td', { class: 'hex-offset', text: l.offset.toString(16).padStart(8, '0') }),
            h('td', { class: 'hex-bytes', text: l.hex }),
            h('td', { class: 'hex-ascii', text: l.ascii }));
        });
        const prevBtn = h('button', { class: 'btn small', type: 'button', disabled: hx.offset <= 0, onclick: function () { loadHex(st.category, st.hexPath, Math.max(0, hx.offset - 256)); } }, 'Prev 256');
        const nextBtn = h('button', { class: 'btn small', type: 'button', disabled: hx.eof, onclick: function () { loadHex(st.category, st.hexPath, hx.offset + 256); } }, 'Next 256');
        return panelEl({
          title: 'Hex preview: ' + hx.relative_path,
          sub: 'file size ' + fmtBytes(hx.size) + ' | offset 0x' + hx.offset.toString(16) + ' | showing ' + hx.length + ' bytes' + (hx.eof ? ' | end of file' : ''),
          actions: [prevBtn, nextBtn, h('button', { class: 'btn small ghost', type: 'button', onclick: function () { st.hex = null; st.hexPath = null; st.hexError = null; drawBody(); } }, 'Close')],
          flush: true,
        }, h('div', { class: 'table-wrap', style: { padding: '8px 12px', maxHeight: '300px', overflow: 'auto' } },
          h('table', { class: 'hex-table' }, h('tbody', null, rows))));
      }

      function drawFiles() {
        const cols = h('div', { class: 'stack-cards' });
        const left = panelEl({ title: 'Categories', sub: st.dirs && st.dirs.available ? st.dirs.directories.length + ' directories' : 'unavailable', flush: true });
        if (!st.dirs || !st.dirs.available) {
          left.appendChild(issueNote((st.dirs && st.dirs.error) || 'Media directory is not readable.', 'bad'));
          left.appendChild(emptyEl('Media directory not readable', 'Grant shared-storage read access to this app (or run with --media-root <path> pointing at the WhatsApp Media directory).'));
          cols.appendChild(left);
          bodyHost.appendChild(cols);
          return;
        }
        const dirRows = (st.dirs.directories || []).filter(function (d) { return !d.error; });
        if (!dirRows.length) left.appendChild(emptyEl('No media directories found'));
        else {
          left.appendChild(tableEl([
            { key: 'name', label: 'Directory', render: function (r) { return h('span', { class: 'break', text: r.name }); } },
            { key: 'file_count', label: 'Files', numeric: true },
            { key: 'bytes', label: 'Size', numeric: true, render: function (r) { return fmtBytes(r.bytes); } },
          ], dirRows, {
            rowKey: function (r) { return r.name; },
            selectedKey: st.category,
            onRowClick: function (r) { if (st.category === r.name) return; st.category = r.name; st.files = null; st.hex = null; st.hexPath = null; st.hexError = null; st.fileQuery = ''; st.fileSort = 'name'; st.fileOffset = 0; loadFiles(); },
            maxHeight: '520px',
          }));
          const trunc = dirRows.filter(function (d) { return d.truncated; });
          if (trunc.length) left.appendChild(issueNote('Scan cap reached (20,000 files per directory): ' + trunc.map(function (d) { return d.name; }).join(', '), ''));
        }
        cols.appendChild(left);

        const right = h('div', { class: 'stack-cards' });
        if (!st.category) {
          right.appendChild(panelEl({ title: 'Files' }, emptyEl('No category selected', 'Pick a media directory on the left.')));
        } else {
          const qInput = h('input', { type: 'search', placeholder: 'Filter by relative path', value: st.fileQuery, 'aria-label': 'File filter' });
          qInput.addEventListener('keydown', function (ev) { if (ev.key === 'Enter') { st.fileQuery = qInput.value.trim(); st.fileOffset = 0; loadFiles(); } });
          const sortSel = h('select', { 'aria-label': 'File sort' },
            [['name', 'path'], ['size', 'size'], ['mtime', 'modified']].map(function (p) { return h('option', { value: p[0], selected: st.fileSort === p[0] }, p[1]); }));
          const filterBtn = h('button', { class: 'btn small primary', type: 'button', onclick: function () { st.fileQuery = qInput.value.trim(); st.fileSort = sortSel.value; st.fileOffset = 0; loadFiles(); } }, 'Apply');
          const refreshBtn = h('button', { class: 'btn small', type: 'button', onclick: function () { loadFiles(true); } }, 'Rescan');
          const panel = panelEl({
            title: 'Files: ' + st.category,
            sub: st.files ? fmtNum(st.files.total) + ' of ' + fmtNum(st.files.scanned) + ' scanned' + (st.files.truncated ? ' | scan truncated' : '') : '',
            actions: refreshBtn, flush: true,
          });
          panel.appendChild(h('div', { class: 'form-inline', style: { padding: '10px 12px', borderBottom: '1px solid var(--line)' } },
            fieldEl('Filter', qInput), fieldEl('Sort', sortSel), filterBtn));
          if (st.filesLoading && !st.files) panel.appendChild(loadingEl('Scanning ' + st.category));
          else if (st.filesError) panel.appendChild(errorEl(st.filesError, function () { loadFiles(); }));
          else if (!st.files) panel.appendChild(loadingEl('No files loaded'));
          else if (!st.files.files.length) panel.appendChild(emptyEl('No files match', 'Clear the filter or pick another directory.'));
          else {
            panel.appendChild(tableEl([
              { key: 'relative_path', label: 'Path', className: 'break', render: function (r) {
                  return h('div', null, h('div', { class: 'mono break', text: r.relative_path }), h('div', { class: 'sub', text: r.name }));
                } },
              { key: 'kind', label: 'Kind', render: function (r) { return badge(r.kind, r.kind === 'other' ? '' : 'info'); } },
              { key: 'size', label: 'Size', numeric: true, render: function (r) { return fmtBytes(r.size); } },
              { key: 'mtime', label: 'Modified', render: function (r) { return fmtMs(r.mtime * 1000); }, className: 'tight' },
              { key: 'relative_path', label: '', render: function (r) {
                  return h('button', { class: 'btn small', type: 'button', onclick: function () { loadHex(st.category, r.relative_path, 0); } }, 'Hex');
                } },
            ], st.files.files, { maxHeight: '420px' }));
            panel.appendChild(pagerEl({ total: st.files.total, limit: st.files.limit, offset: st.files.offset, onPage: function (off) { st.fileOffset = off; loadFiles(); } }));
          }
          right.appendChild(panel);
          const hexPanel = drawHex();
          if (hexPanel) right.appendChild(hexPanel);
        }
        cols.appendChild(right);
        bodyHost.appendChild(cols);
      }

      function drawRecords() {
        const rec = st.records;
        const qInput = h('input', { type: 'search', placeholder: 'Name, caption, path or MIME', value: st.recQuery, 'aria-label': 'Record search' });
        qInput.addEventListener('keydown', function (ev) { if (ev.key === 'Enter') { st.recQuery = qInput.value.trim(); st.recOffset = 0; loadRecords(); } });
        const mimeInput = h('input', { type: 'text', placeholder: 'image/, video/mp4', value: st.recMime, spellcheck: 'false', 'aria-label': 'MIME filter' });
        const btn = h('button', { class: 'btn small primary', type: 'button', onclick: function () { st.recQuery = qInput.value.trim(); st.recMime = mimeInput.value.trim(); st.recOffset = 0; loadRecords(); } }, 'Search');
        const panel = panelEl({
          title: 'Database media records',
          sub: rec ? fmtNum(rec.total) + ' matching message_media rows' : 'from the msgstore snapshot',
          flush: true,
        });
        panel.appendChild(h('div', { class: 'form-inline', style: { padding: '10px 12px', borderBottom: '1px solid var(--line)' } },
          fieldEl('Filter', qInput), fieldEl('MIME', mimeInput), btn));
        if (st.recordsLoading && !rec) panel.appendChild(loadingEl('Querying message_media'));
        else if (st.recordsError) {
          panel.appendChild(st.recordsError.code === 'database_error' || st.recordsError.code === 'snapshot_missing'
            ? snapshotMissingPanel('No msgstore snapshot', 'Refresh snapshots to inspect message_media.', function () { st.tab = 'records'; init(); })
            : errorEl(st.recordsError, loadRecords));
          bodyHost.appendChild(panel);
          return;
        } else if (!rec) panel.appendChild(loadingEl('No records loaded'));
        else if (!rec.records.length) panel.appendChild(emptyEl('No media records match', 'Clear the text or MIME filter and search again.'));
        else {
          panel.appendChild(tableEl([
            { key: 'time', label: 'Time', render: function (r) { return fmtIsoTime(r.time); }, className: 'tight' },
            { key: 'chat_name', label: 'Chat', render: function (r) { return h('div', null, h('div', { class: 'break', text: r.chat_name }), h('div', { class: 'sub mono', text: (r.from_me ? 'me' : 'them') + ' | msg ' + r.message_id })); } },
            { key: 'mime_type', label: 'MIME', className: 'mono' },
            { key: 'media_name', label: 'File', render: function (r) { return h('div', null, h('div', { class: 'break', text: r.media_name || '(unnamed)' }), h('div', { class: 'sub', text: r.media_caption || '' })); } },
            { key: 'file_size', label: 'Size', numeric: true, render: function (r) { return fmtBytes(r.file_size); } },
            { key: 'dimensions', label: 'Dims', className: 'small tight', render: function (r) { return r.width && r.height ? r.width + 'x' + r.height : ''; } },
            { key: 'on_disk', label: 'On disk', render: function (r) {
                if (r.on_disk === null || r.on_disk === undefined) return '';
                return r.on_disk ? badge('found', 'ok') : badge('missing', 'warn');
              } },
          ], rec.records, {
            maxHeight: '420px',
            rowKey: function (r) { return r.message_id; },
            selectedKey: st.recordDetail ? st.recordDetail.message_id : undefined,
            onRowClick: function (r) { st.recordDetail = r; drawRecords(); },
          }));
          panel.appendChild(pagerEl({ total: rec.total, limit: rec.limit, offset: rec.offset, onPage: function (off) { st.recOffset = off; loadRecords(); } }));
        }
        bodyHost.appendChild(panel);
        if (st.recordDetail) {
          bodyHost.appendChild(panelEl({ title: 'Selected media record', sub: 'message ' + st.recordDetail.message_id,
            actions: h('button', { class: 'btn small ghost', type: 'button', onclick: function () { st.recordDetail = null; drawRecords(); } }, 'Close') },
            dataView(st.recordDetail, { depth: 2 })));
        }
      }

      function drawBody() {
        clearEl(bodyHost);
        if (st.tab === 'records') drawRecords();
        else drawFiles();
      }

      async function loadFiles(refresh) {
        if (!st.category) return;
        const seq = ++filesSeq;
        st.filesLoading = true;
        st.filesError = null;
        drawBody();
        try {
          const r = await apiGet('/api/media/files', {
            category: st.category, q: st.fileQuery, sort: st.fileSort,
            limit: st.fileLimit, offset: st.fileOffset, refresh: refresh ? '1' : '',
          });
          if (seq !== filesSeq) return;
          st.files = r;
        } catch (err) {
          if (seq !== filesSeq) return;
          st.files = null;
          st.filesError = err;
        }
        if (!view.isConnected || seq !== filesSeq) return;
        st.filesLoading = false;
        drawBody();
      }

      async function loadHex(category, path, offset) {
        st.hexPath = path;
        st.hexError = null;
        try {
          st.hex = await apiGet('/api/media/hex', { category: category, path: path, offset: offset, length: 256 });
        } catch (err) {
          st.hex = null;
          st.hexError = err;
          failToast(err, 'media.hex');
        }
        if (!view.isConnected) return;
        drawBody();
      }

      async function loadRecords() {
        st.recordsLoading = true;
        st.recordsError = null;
        drawBody();
        try {
          st.records = await apiGet('/api/media/records', {
            q: st.recQuery, mime: st.recMime, limit: st.recLimit, offset: st.recOffset,
          });
        } catch (err) {
          st.records = null;
          st.recordsError = err;
        }
        if (!view.isConnected) return;
        st.recordsLoading = false;
        drawBody();
      }

      App.stopPoll = null;
      await init();
    },
  };
})();
