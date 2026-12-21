/* Views: Compatibility, Scripts, Plugins, Reports, Logs. */
(function () {
  'use strict';
  const V = App.views;

  /* ====================================================================== */
  /* Compatibility                                                          */
  /* ====================================================================== */

  V.compatibility = {
    title: 'Compatibility',
    subtitle: 'Version anchors and presence checks against the knowledge base',
    group: 'Tools',
    async render(view) {
      clearEl(view);
      const st = {
        data: null,
        error: null,
        loading: false,
        liveError: null,
        filter: 'all',
        selectedId: null,
        attached: false,
        liveUsed: false,
      };
      const bodyHost = h('div');
      const detailHost = h('div');

      async function load(live) {
        st.loading = true;
        st.liveError = null;
        if (!st.data) {
          clearEl(bodyHost);
          bodyHost.appendChild(loadingEl('Evaluating version anchors'));
        }
        drawButtons();
        try {
          const data = live ? await apiPost('/api/compat/evaluate', { live: true }) : await apiGet('/api/compat');
          st.data = data;
          st.liveUsed = !!live;
        } catch (err) {
          if (live) st.liveError = err;
          else st.error = err;
          if (!live) st.data = null;
          if (live) failToast(err, 'compat.evaluate');
        }
        if (!view.isConnected) return;
        st.loading = false;
        drawAll();
      }

      let buttonsHost = h('div', { class: 'btn-row' });
      function drawButtons() {
        clearEl(buttonsHost);
        const evalBtn = h('button', {
          class: 'btn small primary', type: 'button', disabled: st.loading,
          onclick: function () { busy(evalBtn, async function () { await load(false); }); },
        }, st.loading ? 'Evaluating...' : 'Evaluate (offline sources)');
        const liveBtn = h('button', {
          class: 'btn small', type: 'button', disabled: st.loading || !st.attached,
          title: st.attached ? 'Also run live class checks in the attached process' : 'Attach to the process first',
          onclick: function () { busy(liveBtn, async function () { await load(true); }); },
        }, 'Evaluate with live checks');
        buttonsHost.appendChild(evalBtn);
        buttonsHost.appendChild(liveBtn);
      }

      function stateTone(state) {
        if (state === 'present') return 'ok';
        if (state === 'absent') return 'bad';
        return 'warn';
      }

      function drawDetail() {
        clearEl(detailHost);
        if (!st.selectedId || !st.data) return;
        const anchor = (st.data.anchors || []).find(function (a) { return a.id === st.selectedId; });
        if (!anchor) return;
        const p = anchor.presence || {};
        const sources = p.sources || {};
        detailHost.appendChild(panelEl({
          title: 'Anchor: ' + anchor.label,
          sub: anchor.id + ' | ' + anchor.type,
          actions: h('button', { class: 'btn small ghost', type: 'button', onclick: function () { st.selectedId = null; drawAll(); } }, 'Close'),
        },
          defsEl([
            ['Target', h('span', { class: 'mono break', text: anchor.target })],
            ['Origin', anchor.origin || 'n/a'],
            ['Confidence', anchor.status || 'n/a'],
            ['Purpose', anchor.purpose || 'n/a'],
            ['Presence', badge(p.state, stateTone(p.state))],
            ['Checked sources', Object.keys(sources).length ? Object.keys(sources).join(', ') : 'none available'],
          ]),
          h('div', { style: { marginTop: '10px' } }, dataView(anchor, { depth: 2 }))));
      }

      function drawAll() {
        clearEl(bodyHost);
        drawButtons();
        if (st.error) {
          bodyHost.appendChild(panelEl({ title: 'Compatibility evaluation' }, errorEl(st.error, function () { load(false); })));
          return;
        }
        const d = st.data;
        if (!d) {
          bodyHost.appendChild(panelEl({ title: 'Compatibility evaluation' },
            emptyEl('No evaluation yet', 'Press Evaluate to map the knowledge-base anchors against the static DEX index, database snapshots and preferences.')));
          return;
        }
        const ref = d.reference_build || {};
        const summary = d.summary || {};
        const notes = [];
        if (d.version_matches_reference === false) {
          notes.push(issueNote('Observed WhatsApp ' + (d.observed_version || 'unknown') + ' differs from the reference build ' + (ref.version_name || 'n/a') + '. Anchors describe the reference build; treat mismatches as leads, not facts.', ''));
        } else if (d.version_matches_reference === true) {
          notes.push(issueNote('Observed build matches the reference build ' + ref.version_name + '.', 'info'));
        }
        if (st.liveError) {
          notes.push(issueNote('Live evaluation failed: ' + errMessage(st.liveError), 'bad'));
        }
        if (!st.liveUsed) {
          notes.push(issueNote('Offline evaluation checks class anchors only when a DEX index exists, table anchors from msgstore and wa snapshots, and preference anchors from shared_prefs. Anchor state can stay unknown until those sources exist.', 'info'));
        }

        bodyHost.appendChild(h('div', { class: 'grid cols-auto summary-strip' },
          statEl('Reference build', ref.version_name || 'n/a', (ref.package || '') + ' | Android ' + (ref.android || 'n/a'), ''),
          statEl('Observed build', d.observed_version || 'unknown', d.version_matches_reference === null || d.version_matches_reference === undefined ? 'package facts unavailable' : (d.version_matches_reference ? 'matches reference' : 'differs from reference'), d.version_matches_reference === false ? 'warn' : (d.version_matches_reference ? 'ok' : '')),
          statEl('Present', fmtNum(summary.present), 'anchors confirmed in at least one source', summary.present ? 'ok' : ''),
          statEl('Absent', fmtNum(summary.absent), 'anchors missing where a source could answer', summary.absent ? 'bad' : ''),
          statEl('Unknown', fmtNum(summary.unknown), 'no source could answer yet', summary.unknown ? 'warn' : '')));

        for (const n of notes) bodyHost.appendChild(n);

        const anchors = d.anchors || [];
        const shown = anchors.filter(function (a) {
          if (st.filter === 'all') return true;
          return (a.presence || {}).state === st.filter;
        });
        const filterBtn = function (id, label) {
          return h('button', {
            class: 'btn small' + (st.filter === id ? ' active' : ''), type: 'button',
            onclick: function () { st.filter = id; drawAll(); },
          }, label);
        };
        const tablePanel = panelEl({
          title: 'Anchors',
          sub: shown.length + ' of ' + anchors.length + ' shown',
          actions: [filterBtn('all', 'All'), filterBtn('present', 'Present'), filterBtn('absent', 'Absent'), filterBtn('unknown', 'Unknown')],
          flush: true,
        });
        if (!anchors.length) tablePanel.appendChild(emptyEl('Knowledge base has no anchors'));
        else if (!shown.length) tablePanel.appendChild(emptyEl('No anchors with this state'));
        else {
          tablePanel.appendChild(tableEl([
            { key: 'id', label: 'ID', className: 'mono tight' },
            { key: 'type', label: 'Type', render: function (r) { return badge(r.type, ''); } },
            { key: 'label', label: 'Label', render: function (r) { return h('div', null, h('div', { class: 'strong', text: r.label }), h('div', { class: 'sub', text: r.purpose || '' })); } },
            { key: 'target', label: 'Target', className: 'mono break' },
            { key: 'presence', label: 'State', render: function (r) { return badge((r.presence || {}).state || 'unknown', stateTone((r.presence || {}).state)); } },
            { key: 'origin', label: 'Origin', className: 'small' },
          ], shown, {
            rowKey: function (r) { return r.id; },
            selectedKey: st.selectedId,
            onRowClick: function (r) { st.selectedId = r.id; drawAll(); },
            maxHeight: '460px',
          }));
        }
        bodyHost.appendChild(tablePanel);
        drawDetail();
        if (st.selectedId) bodyHost.appendChild(detailHost);

        const limits = d.limits || [];
        const limitsPanel = panelEl({ title: 'Known limits', sub: 'Documented boundaries of this toolkit', flush: true });
        if (!limits.length) limitsPanel.appendChild(emptyEl('No limits recorded in the knowledge base'));
        else {
          limitsPanel.appendChild(tableEl([
            { key: 'id', label: 'ID', className: 'mono tight' },
            { key: 'title', label: 'Limit', render: function (r) { return h('div', null, h('div', { class: 'strong', text: r.title }), h('div', { class: 'sub break', text: r.detail || '' })); } },
            { key: 'status', label: 'Status', render: function (r) { return badge(r.status || 'documented', ''); } },
          ], limits));
        }
        bodyHost.appendChild(limitsPanel);
      }

      view.appendChild(panelEl({
        title: 'Version compatibility',
        sub: 'The knowledge base pins anchors to one observed build. This view checks which anchors exist here.',
      }, buttonsHost));
      view.appendChild(bodyHost);
      await Promise.allSettled([apiGet('/api/runtime/status').then(function (s) { st.attached = !!s.attached; }).catch(function () {})]);
      await load(false);
    },
  };

  /* ====================================================================== */
  /* Scripts                                                                */
  /* ====================================================================== */

  V.scripts = {
    title: 'Scripts',
    subtitle: 'JSON step scripts over runtime, hook and snapshot operations',
    group: 'Tools',
    async render(view) {
      clearEl(view);
      const st = {
        list: [], listError: null,
        selectedId: null, source: null, script: null,
        editorText: '', editorDirty: false,
        idInput: null, runResult: null, runError: null, runLoading: false,
        savedNote: null,
      };
      const listHost = h('div');
      const editorHost = h('div');
      const resultHost = h('div');
      let idInput, editorArea, nameInput, descInput, tagsInput;

      function newTemplate() {
        return {
          name: 'new-script',
          description: 'Short description of what this script checks.',
          tags: [],
          steps: [
            { op: 'runtime.call', method: 'runtime.info', as: 'info' },
            { op: 'report', key: 'info', value: '{{info}}' },
          ],
        };
      }

      function drawList() {
        clearEl(listHost);
        const refreshBtn = h('button', { class: 'btn small', type: 'button', onclick: function () { loadList(); } }, 'Refresh');
        const newBtn = h('button', { class: 'btn small', type: 'button', onclick: function () { openNew(); } }, 'New script');
        const panel = panelEl({ title: 'Scripts', sub: st.list.length + ' available (built-in and user)', actions: [refreshBtn, newBtn], flush: true });
        if (st.listError) panel.appendChild(errorEl(st.listError, loadList));
        else if (!st.list.length) panel.appendChild(emptyEl('No scripts found', 'Built-in scripts live in the scripts directory of the installation; saved user scripts live in the application home.'));
        else {
          panel.appendChild(tableEl([
            { key: 'id', label: 'ID', className: 'mono break' },
            { key: 'name', label: 'Name', render: function (r) {
                return h('div', null,
                  h('div', { class: 'strong', text: r.name }),
                  h('div', { class: 'sub', text: r.description || '' }),
                  r.error ? h('div', { class: 'sub', text: 'error: ' + r.error }) : null);
              } },
            { key: 'source', label: 'Source', render: function (r) { return badge(r.source, r.source === 'user' ? 'accent' : ''); } },
            { key: 'step_count', label: 'Steps', numeric: true },
          ], st.list, {
            rowKey: function (r) { return r.id; },
            selectedKey: st.selectedId,
            onRowClick: function (r) { openScript(r.id); },
          }));
        }
        listHost.appendChild(panel);
      }

      function setEditor(script, id, source, path) {
        st.selectedId = id;
        st.source = source;
        st.script = Object.assign({}, script, { path: path || null });
        st.editorText = JSON.stringify(script, null, 2);
        st.editorDirty = false;
        st.savedNote = null;
        if (nameInput) nameInput.value = script.name || id || '';
        if (descInput) descInput.value = script.description || '';
        if (tagsInput) tagsInput.value = (script.tags || []).join(', ');
        if (idInput) idInput.value = id || '';
        if (editorArea) editorArea.value = st.editorText;
      }

      function redrawEditor() {
        clearEl(editorHost);
        idInput = h('input', { type: 'text', value: st.selectedId || '', spellcheck: 'false', placeholder: 'my-script', 'aria-label': 'Script id' });
        idInput.title = st.selectedId && st.source === 'builtin'
          ? 'Built-in scripts are not overwritten. Enter a new id and press Save to keep a user copy.'
          : 'Letters, digits, dot, dash and underscore.';
        nameInput = h('input', { type: 'text', value: st.script ? (st.script.name || '') : '', 'aria-label': 'Script name' });
        descInput = h('input', { type: 'text', value: st.script ? (st.script.description || '') : '', 'aria-label': 'Description' });
        tagsInput = h('input', { type: 'text', value: st.script ? (st.script.tags || []).join(', ') : '', placeholder: 'comma, separated, tags', 'aria-label': 'Tags' });
        editorArea = h('textarea', { class: 'code', rows: 18, spellcheck: 'false', 'aria-label': 'Script JSON' });
        editorArea.value = st.editorText;
        editorArea.addEventListener('input', function () { st.editorDirty = true; st.editorText = editorArea.value; });
        const errorBox = h('div', { class: 'form-error', role: 'alert' });

        function buildScript() {
          clearEl(errorBox);
          const parsed = parseJsonInput(editorArea.value);
          if (!parsed.ok) { errorBox.textContent = 'Script JSON is invalid: ' + parsed.error; return null; }
          const obj = parsed.value;
          if (obj === null || typeof obj !== 'object' || Array.isArray(obj)) { errorBox.textContent = 'Script must be a JSON object with a steps array.'; return null; }
          if (!Array.isArray(obj.steps)) { errorBox.textContent = 'Script needs a steps array.'; return null; }
          if (nameInput.value.trim()) obj.name = nameInput.value.trim();
          if (descInput.value.trim()) obj.description = descInput.value.trim();
          else delete obj.description;
          obj.tags = tagsInput.value.split(',').map(function (s) { return s.trim(); }).filter(Boolean);
          return obj;
        }

        const saveBtn = h('button', {
          class: 'btn small primary', type: 'button',
          onclick: function () {
            const script = buildScript();
            if (!script) return;
            let id = idInput.value.trim();
            if (!id) { errorBox.textContent = 'Enter a script id to save as.'; return; }
            if (st.selectedId && st.source === 'builtin' && id === st.selectedId) {
              errorBox.textContent = 'Change the id to save a user copy; built-in scripts are not overwritten.';
              return;
            }
            busy(saveBtn, async function () {
              try {
                const r = await apiPost('/api/scripts/save', { id: id, script: script });
                toast('Saved script ' + r.id, 'ok');
                await loadList();
                await openScript(r.id);
                st.savedNote = 'Saved ' + r.id + ' to ' + r.path;
                redrawEditor();
              } catch (err) { errorBox.textContent = errMessage(err); failToast(err, 'scripts.save'); }
            });
          },
        }, 'Save');
        const runBtn = h('button', {
          class: 'btn small', type: 'button',
          onclick: function () {
            const script = buildScript();
            if (!script) return;
            runScript({ script: script }, 'editor script');
          },
        }, 'Run editor contents');
        const runSavedBtn = h('button', {
          class: 'btn small', type: 'button', disabled: !st.selectedId || st.source !== 'user' && st.source !== 'builtin',
          onclick: function () {
            if (!st.selectedId) return;
            runScript({ id: st.selectedId }, st.selectedId);
          },
        }, 'Run saved');
        const deleteBtn = h('button', {
          class: 'btn small danger', type: 'button', disabled: !(st.selectedId && st.source === 'user'),
          title: st.source === 'builtin' ? 'Built-in scripts cannot be deleted' : '',
          onclick: function () {
            const id = st.selectedId;
            if (!id) return;
            if (!window.confirm('Delete user script ' + id + '? This removes ' + id + '.json from the application home.')) return;
            busy(deleteBtn, async function () {
              try {
                await apiPost('/api/scripts/delete', { id: id });
                toast('Deleted script ' + id, 'ok');
                st.selectedId = null; st.source = null; st.script = null; st.runResult = null; st.runError = null;
                await loadList();
                redrawEditor();
                drawResult();
              } catch (err) { failToast(err, 'scripts.delete'); }
            });
          },
        }, 'Delete user script');

        const panel = panelEl({
          title: st.selectedId ? 'Script: ' + st.selectedId : 'New script draft',
          sub: st.script && st.source ? 'source ' + st.source + (st.script.path ? ' | ' + st.script.path : '') : 'unsaved',
          actions: [runSavedBtn, saveBtn, deleteBtn],
        });
        if (st.savedNote) panel.appendChild(issueNote(st.savedNote, 'info'));
        if (st.selectedId && st.source === 'builtin') {
          panel.appendChild(issueNote('This is a built-in script. To change it, enter a new id and press Save to keep a user copy in the application home.', 'info'));
        }
        panel.appendChild(h('div', { class: 'form-grid', style: { marginBottom: '8px' } },
          fieldEl('Script ID', idInput, 'Letters, digits, dot, dash and underscore.'),
          fieldEl('Name', nameInput),
          fieldEl('Tags', tagsInput),
          fieldEl('Description', descInput, null, 'wide')));
        panel.appendChild(h('div', { class: 'field', style: { marginBottom: '8px' } },
          h('span', { class: 'label', text: 'Script JSON' }),
          editorArea,
          h('span', { class: 'hint', text: 'Object with name, description, tags, optional keepHooks and a steps array. Template references like {{stepVar.path}} resolve against earlier step results.' })));
        panel.appendChild(h('div', { class: 'row' }, runBtn, h('span', { class: 'muted small', text: 'Runs the JSON currently in the editor without saving. Hooks created by a run are removed at the end unless keepHooks is true.' })));
        panel.appendChild(errorBox);
        editorHost.appendChild(panel);
      }

      function drawResult() {
        clearEl(resultHost);
        if (st.runLoading) { resultHost.appendChild(panelEl({ title: 'Run result' }, loadingEl('Running script'))); return; }
        if (st.runError) { resultHost.appendChild(panelEl({ title: 'Run result' }, errorEl(st.runError))); return; }
        if (!st.runResult) return;
        const r = st.runResult;
        const steps = r.steps || [];
        resultHost.appendChild(panelEl({
          title: 'Run result: ' + r.script,
          sub: (r.ok ? 'passed' : 'failed') + ' | ' + fmtSeconds((r.duration_ms || 0) / 1000) + ' | ' + steps.length + ' step' + (steps.length === 1 ? '' : 's') + (r.hooks_created && r.hooks_created.length ? ' | hooks created ' + r.hooks_created.join(', ') : '') + (r.hooks_removed && r.hooks_removed.length ? ' | hooks removed ' + r.hooks_removed.join(', ') : ''),
        },
          r.error ? issueNote(r.error, 'bad') : issueNote('All steps completed.', 'info'),
          steps.length
            ? tableEl([
                { key: 'index', label: '#', numeric: true, className: 'tight' },
                { key: 'op', label: 'Op', className: 'mono tight' },
                { key: 'title', label: 'Title' },
                { key: 'ok', label: 'State', render: function (s) { return s.ok ? badge('ok', 'ok') : badge('failed', 'bad'); } },
                { key: 'duration_ms', label: 'Duration', numeric: true, render: function (s) { return fmtSeconds((s.duration_ms || 0) / 1000); } },
                { key: 'error', label: 'Error', render: function (s) { return h('span', { class: 'break', text: s.error || '' }); } },
              ], steps, { maxHeight: '300px' })
            : emptyEl('No steps recorded'),
          h('div', { class: 'grid cols-2', style: { marginTop: '10px' } },
            panelEl({ title: 'Reported values', sub: 'report keys collected by report steps', flush: true },
              Object.keys(r.report || {}).length
                ? h('div', { class: 'panel-body' }, dataView(r.report, { depth: 2 }))
                : emptyEl('No report keys', 'Add a report step to surface specific values here.')),
            panelEl({ title: 'Step outputs', sub: 'variables bound with the as field', flush: true },
              Object.keys(r.vars || {}).length
                ? h('div', { class: 'panel-body' }, dataView(r.vars, { depth: 2 }))
                : emptyEl('No bound variables'))),
          h('details', { style: { marginTop: '10px' } },
            h('summary', { class: 'small muted', text: 'Full run document' }),
            h('div', { style: { marginTop: '6px' } }, dataView(r, { depth: 2 })))));
      }

      async function runScript(payload, label) {
        st.runLoading = true;
        st.runError = null;
        st.runResult = null;
        drawResult();
        try {
          const r = await apiPost('/api/scripts/run', payload);
          st.runResult = r;
          if (r.ok) toast('Script ' + label + ' finished in ' + fmtSeconds((r.duration_ms || 0) / 1000), 'ok');
          else failToast(new Error('Script failed: ' + (r.error || 'unknown error')), 'scripts.run');
          await loadList();
        } catch (err) {
          st.runError = err;
          failToast(err, 'scripts.run');
        }
        if (!view.isConnected) return;
        st.runLoading = false;
        drawResult();
      }

      function openNew() {
        st.selectedId = null;
        st.source = null;
        setEditor(newTemplate(), '', '');
        drawList();
        redrawEditor();
        drawResult();
        if (idInput) idInput.focus();
      }

      async function openScript(id) {
        try {
          const data = await apiGet('/api/scripts/get', { id: id });
          const source = data.source;
          const path = data.path;
          const script = Object.assign({}, data);
          delete script.source; delete script.path; delete script.id;
          setEditor(script, id, source, path);
          drawList();
          redrawEditor();
          drawResult();
        } catch (err) {
          failToast(err, 'scripts.get');
        }
      }

      async function loadList() {
        try {
          const r = await apiGet('/api/scripts');
          st.list = r.scripts || [];
          st.listError = null;
        } catch (err) {
          st.listError = err;
        }
        if (!view.isConnected) return;
        drawList();
      }

      const opsRows = [
        ['runtime.call', 'method, params, timeout', 'Calls an exposed agent method such as runtime.ping or selftest.bundle.'],
        ['hook.add', 'className, methodName, mode, argumentTypes, returnType, captureStack, javaStack, captureThis, captureArgs, maxHits, crashMessage', 'Installs a hook. Auto-removed at the end of the run unless keepHooks is true.'],
        ['hook.remove', 'hookId', 'Removes a hook.'],
        ['object.list', '', 'Lists captured object references.'],
        ['db.query', 'database, sql, limit, timeout_ms', 'Runs one read-only SELECT against a snapshot.'],
        ['db.tables', 'database', 'Lists tables and views in a snapshot.'],
        ['db.stats', 'database', 'Snapshot stats and key row counts.'],
        ['messaging.summary', '', 'Messaging counts from the msgstore snapshot.'],
        ['profile.own', '', 'Own account keys and activity.'],
        ['device.facts', '', 'Root, device and injector facts.'],
        ['compat.evaluate', 'live', 'Evaluates version anchors.'],
        ['sleep', 'seconds', 'Waits up to 15 seconds.'],
        ['set', 'value', 'Binds a literal value.'],
        ['report', 'key, value', 'Adds a value to the run report.'],
        ['assert', 'equals [a,b], notNull, truthy, contains {value,item,count?}, atLeast {value,min}', 'Fails the step when the condition is false.'],
      ];

      listHost.style.marginBottom = '12px';
      view.appendChild(listHost);
      view.appendChild(editorHost);
      view.appendChild(resultHost);
      view.appendChild(panelEl({ title: 'Operations', sub: 'Step ops understood by the script engine', flush: true },
        tableEl([
          { key: '0', label: 'Op', className: 'mono tight' },
          { key: '1', label: 'Fields', className: 'mono small break' },
          { key: '2', label: 'Behaviour' },
        ], opsRows)));
      view.appendChild(h('div', { class: 'footer-note', text: 'Any step may set as, title and continueOnError. Templates use {{var}} or {{var.path}}. Unknown ops fail the step.' }));

      await loadList();
      setEditor(newTemplate(), '', '');
      redrawEditor();
      drawResult();
      if (App.state.pendingScript) {
        const id = App.state.pendingScript;
        App.state.pendingScript = null;
        await openScript(id);
      } else if (st.list.length) {
        await openScript(st.list[0].id);
      }
    },
  };

  /* ====================================================================== */
  /* Plugins                                                                */
  /* ====================================================================== */

  V.plugins = {
    title: 'Plugins',
    subtitle: 'Filesystem plugins that add report sections',
    group: 'Tools',
    async render(view) {
      clearEl(view);
      const st = { plugins: [], error: null, loading: false, selectedId: null, pluginsDir: '' };
      const listHost = h('div');
      const detailHost = h('div');

      function drawDetail() {
        clearEl(detailHost);
        if (!st.selectedId) return;
        const p = st.plugins.find(function (x) { return x.id === st.selectedId; });
        if (!p) return;
        const sectionRows = (p.report_sections || []).map(function (s) { return { id: s.id, title: s.title }; });
        const logRows = (p.logs || []).map(function (line, i) { return { n: i + 1, line: line }; });
        detailHost.appendChild(panelEl({
          title: 'Plugin: ' + p.name,
          sub: 'id ' + p.id + (p.version ? ' | version ' + p.version : '') + ' | api v' + (p.api_version === null || p.api_version === undefined ? '?' : p.api_version),
          actions: h('button', { class: 'btn small ghost', type: 'button', onclick: function () { st.selectedId = null; drawAll(); } }, 'Close'),
        },
          p.error ? issueNote('Plugin error: ' + p.error, 'bad') : null,
          defsEl([
            ['Path', h('span', { class: 'mono break', text: p.path })],
            ['Loaded', p.loaded ? badge('loaded', 'ok') : badge('not loaded', '')],
            ['Loaded at', p.loaded_at ? fmtEpochSec(p.loaded_at) : 'n/a'],
            ['Description', p.description || 'n/a'],
            ['Report sections', String(sectionRows.length)],
          ]),
          h('div', { class: 'micro', style: { margin: '10px 0 4px' }, text: 'Report sections' }),
          sectionRows.length
            ? tableEl([
                { key: 'id', label: 'Section ID', className: 'mono' },
                { key: 'title', label: 'Title' },
              ], sectionRows)
            : emptyEl('No report sections registered', 'A loaded plugin registers sections through api.register_report_section during register(api).'),
          h('div', { class: 'micro', style: { margin: '10px 0 4px' }, text: 'Plugin log' }),
          logRows.length
            ? h('div', { class: 'code-box' }, logRows.map(function (r) { return h('div', { class: 'mono small break', text: r.n + ': ' + r.line }); }))
            : h('div', { class: 'muted small', text: 'No log lines.' })));
      }

      function drawList() {
        clearEl(listHost);
        const discoverBtn = h('button', {
          class: 'btn small', type: 'button',
          onclick: function () {
            busy(discoverBtn, async function () {
              try {
                const r = await apiPost('/api/plugins/discover', {});
                st.plugins = r.plugins || [];
                st.error = null;
                toast('Discovered ' + st.plugins.length + ' plugin' + (st.plugins.length === 1 ? '' : 's'), 'ok');
              } catch (err) { failToast(err, 'plugins.discover'); }
              if (view.isConnected) drawAll();
            });
          },
        }, 'Rescan plugins directory');
        const panel = panelEl({
          title: 'Plugins',
          sub: st.plugins.length + ' found in ' + (st.pluginsDir || 'the plugins directory'),
          actions: discoverBtn, flush: true,
        });
        if (st.error) panel.appendChild(errorEl(st.error, load));
        else if (!st.plugins.length) {
          panel.appendChild(emptyEl('No plugins installed', 'Copy an example plugin folder into ' + (st.pluginsDir || 'the plugins directory') + ', then press Rescan. Plugins run in the backend process, so only install code you have read.'));
        } else {
          panel.appendChild(tableEl([
            { key: 'id', label: 'Plugin', render: function (r) {
                return h('div', null, h('div', { class: 'strong', text: r.name }), h('div', { class: 'sub mono', text: r.id + (r.version ? '  v' + r.version : '') }), h('div', { class: 'sub break', text: r.description || '' }));
              } },
            { key: 'loaded', label: 'State', render: function (r) { return r.error ? badge('error', 'bad') : (r.loaded ? badge('loaded', 'ok') : badge('idle', '')); } },
            { key: 'report_sections', label: 'Sections', numeric: true, render: function (r) { return String((r.report_sections || []).length); } },
            { key: 'error', label: 'Error', render: function (r) { return h('span', { class: 'break small', text: r.error || '' }); } },
            { key: 'id', label: 'Actions', render: function (r) {
                const toggle = h('button', {
                  class: 'btn small' + (r.loaded ? '' : ' primary'), type: 'button', disabled: !!r.error && !r.loaded,
                  onclick: function (ev) {
                    ev.stopPropagation();
                    toggle.disabled = true;
                    toggle.textContent = r.loaded ? 'Unloading...' : 'Loading...';
                    (r.loaded ? apiPost('/api/plugins/unload', { id: r.id }) : apiPost('/api/plugins/load', { id: r.id }))
                      .then(function () { toast('Plugin ' + r.id + (r.loaded ? ' unloaded' : ' loaded'), 'ok'); return load(); })
                      .catch(function (err) { failToast(err, 'plugins.' + (r.loaded ? 'unload' : 'load')); return load(); });
                  },
                }, r.loaded ? 'Unload' : 'Load');
                return toggle;
              } },
          ], st.plugins, {
            rowKey: function (r) { return r.id; },
            selectedKey: st.selectedId,
            onRowClick: function (r) { st.selectedId = r.id; drawAll(); },
          }));
        }
        listHost.appendChild(panel);
      }

      function drawAll() {
        drawList();
        drawDetail();
      }

      async function load() {
        try {
          const res = await Promise.all([apiGet('/api/plugins'), apiGet('/api/overview').catch(function () { return null; })]);
          st.plugins = (res[0].plugins) || [];
          st.error = null;
          if (res[1] && res[1].paths) st.pluginsDir = res[1].paths.plugins || '';
        } catch (err) {
          st.error = err;
        }
        if (!view.isConnected) return;
        drawAll();
      }

      view.appendChild(issueNote('Plugins are Python directories with plugin.json and an entry file defining register(api). They run inside this backend process and can register report sections and write to their own log. Load only code you have read.', 'info'));
      view.appendChild(listHost);
      view.appendChild(detailHost);
      view.appendChild(panelEl({ title: 'Plugin contract', sub: 'api_version 1', flush: true },
        tableEl([
          { key: '0', label: 'Manifest / API', className: 'mono tight' },
          { key: '1', label: 'Meaning' },
        ], [
          ['plugin.json', 'JSON object: name, version, description, api_version (must be 1), entry (plain file name inside the plugin folder).'],
          ['register(api)', 'Called once when the plugin loads.'],
          ['api.register_report_section(id, title, callback)', 'Adds a Markdown section to generated reports. callback(context) returns a string, a list of lines, or a JSON-serialisable value.'],
          ['api.log(message)', 'Appends up to 200 lines to the plugin log shown in the details panel.'],
        ])));
      await load();
    },
  };

  /* ====================================================================== */
  /* Reports                                                                */
  /* ====================================================================== */

  V.reports = {
    title: 'Reports',
    subtitle: 'Generated Markdown and JSON state reports',
    group: 'Tools',
    async render(view) {
      clearEl(view);
      const st = {
        reports: [], listError: null,
        selectedId: null, fmt: 'markdown',
        content: null, contentError: null, loading: false,
      };
      const listHost = h('div');
      const detailHost = h('div');

      function download(filename, text, mime) {
        const blob = new Blob([text], { type: mime || 'text/plain;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = h('a', { href: url, download: filename });
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(function () { URL.revokeObjectURL(url); }, 2000);
      }

      function drawDetail() {
        clearEl(detailHost);
        if (!st.selectedId) {
          detailHost.appendChild(panelEl({ title: 'Report preview' },
            emptyEl('No report selected', 'Generate a report to snapshot device, package, runtime, database, messaging, profile, media and compatibility state into Markdown and JSON.')));
          return;
        }
        const panel = panelEl({
          title: st.selectedId,
          sub: st.content ? st.content.path : '',
          actions: [
            h('button', {
              class: 'btn small' + (st.fmt === 'markdown' ? ' active' : ''), type: 'button',
              onclick: function () { st.fmt = 'markdown'; loadReport(st.selectedId); },
            }, 'Markdown'),
            h('button', {
              class: 'btn small' + (st.fmt === 'json' ? ' active' : ''), type: 'button',
              onclick: function () { st.fmt = 'json'; loadReport(st.selectedId); },
            }, 'JSON'),
            h('button', { class: 'btn small ghost', type: 'button', onclick: function () { st.selectedId = null; drawAll(); } }, 'Close'),
          ],
        });
        if (st.loading) panel.appendChild(loadingEl('Loading report'));
        else if (st.contentError) panel.appendChild(errorEl(st.contentError, function () { loadReport(st.selectedId); }));
        else if (st.content) {
          const text = st.content.content || '';
          const isJson = st.content.format === 'json';
          const actionRow = h('div', { class: 'btn-row', style: { marginBottom: '10px' } },
            copyBtn(function () { return text; }, 'Copy ' + (isJson ? 'JSON' : 'Markdown')),
            h('button', {
              class: 'btn small', type: 'button',
              onclick: function () { download(st.selectedId + (isJson ? '.json' : '.md'), text, isJson ? 'application/json' : 'text/markdown'); },
            }, 'Download'));
          if (isJson) {
            let parsed = null;
            try { parsed = JSON.parse(text); } catch (err) { parsed = null; }
            if (text.length > 600000 || !parsed) {
              actionRow.appendChild(h('span', { class: 'muted small', text: parsed ? 'Large report: showing raw text.' : 'Report is not valid JSON; showing raw text.' }));
              panel.appendChild(actionRow);
              panel.appendChild(h('div', { class: 'code-box' }, rawPre(text, 'json')));
            } else {
              panel.appendChild(actionRow);
              panel.appendChild(dataView(parsed, { depth: 2, maxHeight: '640px' }));
            }
          } else {
            actionRow.appendChild(h('span', { class: 'muted small', text: fmtBytes(text.length) + ' of Markdown' }));
            panel.appendChild(actionRow);
            panel.appendChild(h('div', { class: 'code-box', style: { maxHeight: '640px' } }, h('pre', { class: 'raw-pre', text: text })));
          }
        }
        detailHost.appendChild(panel);
      }

      function drawList() {
        clearEl(listHost);
        const genBtn = h('button', {
          class: 'btn small primary', type: 'button',
          onclick: function () {
            busy(genBtn, async function () {
              try {
                const r = await apiPost('/api/reports/generate', {});
                toast('Generated ' + r.id, 'ok');
                await loadList();
                st.selectedId = r.id;
                st.fmt = 'markdown';
                await loadReport(r.id);
              } catch (err) { failToast(err, 'reports.generate'); }
            });
          },
        }, 'Generate report');
        const panel = panelEl({
          title: 'Stored reports',
          sub: st.reports.length ? st.reports.length + ' reports' : 'none generated yet',
          actions: [genBtn, h('button', { class: 'btn small', type: 'button', onclick: function () { loadList(); } }, 'Refresh')],
          flush: true,
        });
        if (st.listError) panel.appendChild(errorEl(st.listError, loadList));
        else if (!st.reports.length) {
          panel.appendChild(emptyEl('No reports yet', 'Generate one to capture the current state. Reports contain device facts and aggregate counts; account identifiers from preferences are redacted, and the runtime hello token is stripped.'));
        } else {
          panel.appendChild(tableEl([
            { key: 'id', label: 'Report ID', className: 'mono break' },
            { key: 'generated_at', label: 'Generated', render: function (r) { return fmtIsoTime(r.generated_at); }, className: 'tight' },
            { key: 'json_bytes', label: 'JSON', numeric: true, render: function (r) { return fmtBytes(r.json_bytes); } },
            { key: 'markdown_bytes', label: 'Markdown', numeric: true, render: function (r) { return fmtBytes(r.markdown_bytes); } },
            { key: 'error', label: 'Error', render: function (r) { return r.error ? badge('unreadable', 'bad') : ''; } },
          ], st.reports, {
            rowKey: function (r) { return r.id; },
            selectedKey: st.selectedId,
            onRowClick: function (r) { st.selectedId = r.id; loadReport(r.id); },
          }));
        }
        listHost.appendChild(panel);
      }

      function drawAll() { drawList(); drawDetail(); }

      async function loadList() {
        try {
          const r = await apiGet('/api/reports');
          st.reports = r.reports || [];
          st.listError = null;
        } catch (err) { st.listError = err; }
        if (!view.isConnected) return;
        drawList();
      }

      async function loadReport(id) {
        st.selectedId = id;
        st.loading = true;
        st.contentError = null;
        drawList();
        drawDetail();
        try {
          st.content = await apiGet('/api/reports/get', { id: id, format: st.fmt === 'markdown' ? 'md' : 'json' });
        } catch (err) {
          st.content = null;
          st.contentError = err;
          failToast(err, 'reports.get');
        }
        if (!view.isConnected) return;
        st.loading = false;
        drawDetail();
      }

      view.appendChild(panelEl({ title: 'Report generator' },
        h('span', { class: 'small muted', text: 'Each report writes report-<UTC timestamp>.md and .json into the reports directory under the application home. Loaded plugins can append their own sections.' })));
      view.appendChild(listHost);
      view.appendChild(detailHost);
      await loadList();
      drawAll();
    },
  };

  /* ====================================================================== */
  /* Logs                                                                   */
  /* ====================================================================== */

  V.logs = {
    title: 'Logs',
    subtitle: 'Server event log, error history and client errors',
    group: 'Tools',
    async render(view) {
      clearEl(view);
      const st = {
        tab: 'server',
        events: [], stats: null, lastSeq: 0, error: null, loading: false,
        level: '', kind: '', search: '', limit: 300,
        selected: null,
        auto: false,
        clientErrors: App.state.clientErrors,
      };
      let timer = null;
      const tabsHost = h('div');
      const bodyHost = h('div');

      function drawTabs() {
        clearEl(tabsHost);
        tabsHost.appendChild(panelEl({ flush: true },
          tabsEl([
            { id: 'server', label: 'Server events', count: st.events.length },
            { id: 'client', label: 'Client errors', count: App.state.clientErrors.length },
          ], st.tab, function (id) {
            st.tab = id;
            if (id === 'server') load(true);
            else drawAll();
          })));
      }

      function levelTone(level) {
        if (level === 'error') return 'bad';
        if (level === 'warn' || level === 'warning') return 'warn';
        return 'info';
      }

      function drawServer() {
        const levelSel = h('select', { 'aria-label': 'Level filter' },
          [['', 'all levels'], ['info', 'info'], ['warn', 'warn'], ['error', 'error']].map(function (p) {
            return h('option', { value: p[0], selected: st.level === p[0] }, p[1]);
          }));
        levelSel.addEventListener('change', function () { st.level = levelSel.value; st.selected = null; load(true); });
        const kindInput = h('input', { type: 'text', placeholder: 'exact kind, e.g. db.refreshed', value: st.kind, spellcheck: 'false', 'aria-label': 'Kind filter' });
        kindInput.addEventListener('keydown', function (ev) { if (ev.key === 'Enter') { st.kind = kindInput.value.trim(); st.selected = null; load(true); } });
        const searchInput = h('input', { type: 'search', placeholder: 'filter message text', value: st.search, 'aria-label': 'Text filter' });
        searchInput.addEventListener('input', function () { st.search = searchInput.value.trim(); drawBody(); });
        const limitSel = h('select', { 'aria-label': 'Limit' },
          [100, 300, 600, 1000].map(function (n) { return h('option', { value: String(n), selected: st.limit === n }, String(n) + ' events'); }));
        limitSel.addEventListener('change', function () { st.limit = parseInt(limitSel.value, 10) || 300; load(true); });
        const applyKind = h('button', { class: 'btn small', type: 'button', onclick: function () { st.kind = kindInput.value.trim(); st.selected = null; load(true); } }, 'Apply kind');
        const refreshBtn = h('button', { class: 'btn small', type: 'button', onclick: function () { load(true); } }, 'Refresh');
        const autoBtn = h('button', {
          class: 'btn small' + (st.auto ? ' active' : ''), type: 'button', 'aria-pressed': st.auto ? 'true' : 'false',
          onclick: function () { st.auto = !st.auto; applyAuto(); drawBody(); },
        }, st.auto ? 'Auto-refresh on' : 'Auto-refresh off');
        const clearBtn = h('button', {
          class: 'btn small danger', type: 'button',
          onclick: function () {
            if (!window.confirm('Clear the server event log? The action itself is recorded as a new event.')) return;
            busy(clearBtn, async function () {
              try { await apiPost('/api/logs/clear', {}); toast('Event log cleared', 'ok'); await load(true); }
              catch (err) { failToast(err, 'logs.clear'); }
            });
          },
        }, 'Clear log');

        const events = st.events.filter(function (e) {
          if (st.search && (e.message || '').toLowerCase().indexOf(st.search.toLowerCase()) === -1 && (e.kind || '').toLowerCase().indexOf(st.search.toLowerCase()) === -1) return false;
          return true;
        }).slice().reverse();
        const stats = st.stats || {};
        const panel = panelEl({
          title: 'Server events',
          sub: (st.stats ? fmtNum(st.stats.total) + ' buffered | ' + fmtNum(st.stats.errors) + ' errors | last seq ' + st.lastSeq : '') + (events.length !== st.events.length ? ' | ' + events.length + ' shown after text filter' : ''),
          flush: true,
        });
        if (st.error) panel.appendChild(errorEl(st.error, function () { load(true); }));
        else if (st.loading && !st.events.length) panel.appendChild(loadingEl('Reading event log'));
        else if (!st.events.length) panel.appendChild(emptyEl('No events match', 'Change the level or kind filter, or press Clear filters.'));
        else if (!events.length) panel.appendChild(emptyEl('No events match the text filter'));
        else {
          panel.appendChild(tableEl([
            { key: 'seq', label: 'Seq', numeric: true, className: 'tight' },
            { key: 'time', label: 'Time', render: function (r) { return fmtIsoTime(r.time); }, className: 'tight' },
            { key: 'level', label: 'Level', render: function (r) { return badge(r.level || 'info', levelTone(r.level)); } },
            { key: 'kind', label: 'Kind', className: 'mono' },
            { key: 'message', label: 'Message', render: function (r) { return h('span', { class: 'break', text: r.message || '' }); } },
          ], events, {
            rowKey: function (r) { return r.seq; },
            selectedKey: st.selected ? st.selected.seq : undefined,
            onRowClick: function (r) { st.selected = r; drawBody(); },
            maxHeight: '480px',
          }));
        }
        const host = h('div');
        host.appendChild(h('div', { class: 'toolbar' },
          fieldEl('Level', levelSel),
          fieldEl('Kind', kindInput),
          applyKind,
          fieldEl('Limit', limitSel),
          refreshBtn, autoBtn, clearBtn));
        host.appendChild(h('div', { class: 'toolbar', style: { borderRadius: 0 } }, fieldEl('Text filter', searchInput)));
        host.appendChild(panel);
        if (st.selected) {
          const sel = st.selected;
          host.appendChild(panelEl({
            title: 'Event #' + sel.seq,
            sub: sel.kind + ' | ' + fmtIsoTime(sel.time),
            actions: h('button', { class: 'btn small ghost', type: 'button', onclick: function () { st.selected = null; drawBody(); } }, 'Close'),
          }, dataView(sel, { depth: 2 })));
        }
        return host;
      }

      function drawClient() {
        const listHost = h('div');
        const errors = App.state.clientErrors;
        const clearBtn = h('button', {
          class: 'btn small danger', type: 'button', disabled: !errors.length,
          onclick: function () { App.state.clientErrors.length = 0; drawAll(); },
        }, 'Clear client errors');
        const panel = panelEl({
          title: 'Client errors',
          sub: errors.length + ' recorded in this browser tab (newest first, capped at 60)',
          actions: clearBtn, flush: true,
        });
        if (!errors.length) {
          panel.appendChild(emptyEl('No client errors', 'Failed API calls and copy errors from this tab appear here with their local timestamp, code, message and context.'));
        } else {
          panel.appendChild(tableEl([
            { key: 'time', label: 'Time', render: function (r) { return fmtIsoTime(r.time); }, className: 'tight' },
            { key: 'code', label: 'Code', className: 'mono' },
            { key: 'context', label: 'Context', className: 'mono small' },
            { key: 'message', label: 'Message', render: function (r) { return h('span', { class: 'break', text: r.message }); } },
          ], errors));
        }
        listHost.appendChild(panel);
        return listHost;
      }

      function drawBody() {
        clearEl(bodyHost);
        bodyHost.appendChild(st.tab === 'server' ? drawServer() : drawClient());
      }

      function drawAll() {
        drawTabs();
        drawBody();
      }

      function applyAuto() {
        if (timer) { clearInterval(timer); timer = null; }
        if (st.auto) timer = setInterval(function () { load(false); }, 2500);
      }

      async function load(showSpinner) {
        if (showSpinner) st.loading = true;
        try {
          const r = await apiGet('/api/logs', { limit: st.limit, level: st.level, kind: st.kind });
          st.events = r.events || [];
          st.stats = r.stats || null;
          st.lastSeq = r.last_seq || 0;
          st.error = null;
        } catch (err) {
          st.error = err;
          if (showSpinner) failToast(err, 'logs.load');
        }
        if (!view.isConnected) return;
        st.loading = false;
        drawAll();
      }

      App.stopPoll = function () { if (timer) { clearInterval(timer); timer = null; } };
      App.onClientErrorsChanged = function () { if (view.isConnected && st.tab === 'client') drawAll(); else if (view.isConnected) drawTabs(); };
      view.appendChild(tabsHost);
      view.appendChild(bodyHost);
      drawAll();
      await load(true);
    },
  };

  /* ====================================================================== */
  /* Patches                                                                */
  /* ====================================================================== */

  V.patches = {
    title: 'Patches',
    subtitle: 'FlexDroid patch bundles, DEX validation and the same-build gate',
    group: 'Tools',
    async render(view) {
      clearEl(view);
      const st = {
        patches: [], storeFile: null, error: null, loading: false,
        selectedId: null, detail: null, detailError: null, detailLoading: false,
        validation: null, validationError: null, validating: false,
        gate: null, gateError: null, gateBusy: false,
      };
      const listHost = h('div');
      const detailHost = h('div');
      const gateHost = h('div');

      function statusTone(status) {
        return status === 'ok' ? 'ok' : (status === 'disabled' ? 'warn' : 'bad');
      }

      function validationFor(index) {
        if (!st.validation || !st.validation.units) return null;
        return st.validation.units.find(function (u) { return u.index === index; }) || null;
      }

      function drawDetail() {
        clearEl(detailHost);
        if (!st.selectedId) {
          detailHost.appendChild(panelEl({ title: 'Patch detail' },
            emptyEl('No patch selected', 'Pick a patch to inspect its units, toggle patches or individual units, and validate them against the active DEX index.')));
          return;
        }
        const row = st.patches.find(function (p) { return p.id === st.selectedId; });
        const detail = st.detail;
        const actions = [];
        if (detail) {
          actions.push(h('button', {
            class: 'btn small' + (st.validating ? ' active' : ''), type: 'button', disabled: st.validating,
            onclick: function (ev) {
              busy(ev.currentTarget, async function () {
                st.validating = true;
                st.validationError = null;
                try {
                  const r = await apiGet('/api/patches/validate', { id: st.selectedId });
                  const item = (r.patches || [])[0];
                  st.validation = item || null;
                  if (!item) st.validationError = new Error('patch did not validate');
                } catch (err) {
                  st.validation = null;
                  st.validationError = err;
                  failToast(err, 'patches.validate');
                }
                if (!view.isConnected) return;
                st.validating = false;
                drawDetail();
              });
            },
          }, 'Validate against DEX'));
          actions.push(h('button', {
            class: 'btn small', type: 'button',
            onclick: function (ev) {
              busy(ev.currentTarget, async function () {
                try {
                  await apiPost(detail.enabled ? '/api/patches/disable' : '/api/patches/enable', { id: st.selectedId });
                  toast((detail.enabled ? 'Disabled ' : 'Enabled ') + detail.name, 'ok');
                  await loadList();
                  await loadDetail(st.selectedId);
                } catch (err) { failToast(err, 'patches.toggle'); }
              });
            },
          }, detail.enabled ? 'Disable patch' : 'Enable patch'));
          actions.push(h('button', {
            class: 'btn small danger', type: 'button',
            onclick: function () {
              if (!window.confirm('Remove patch "' + detail.name + '" from the store?')) return;
              busy(null, async function () {
                try {
                  await apiPost('/api/patches/remove', { id: st.selectedId });
                  toast('Removed ' + detail.name, 'ok');
                  st.selectedId = null;
                  st.detail = null;
                  st.validation = null;
                  await loadList();
                } catch (err) { failToast(err, 'patches.remove'); }
              });
            },
          }, 'Remove'));
          actions.push(h('button', { class: 'btn small ghost', type: 'button', onclick: function () { st.selectedId = null; st.detail = null; st.validation = null; drawAll(); } }, 'Close'));
        }
        const panel = panelEl({
          title: detail ? detail.name : (row ? row.name : st.selectedId),
          sub: detail ? detail.id + ' | ' + (detail.package || '') : st.selectedId,
          actions: actions,
        });
        if (st.detailLoading) panel.appendChild(loadingEl('Loading patch'));
        else if (st.detailError) panel.appendChild(errorEl(st.detailError, function () { loadDetail(st.selectedId); }));
        else if (detail) {
          panel.appendChild(defsEl([
            ['Enabled', badge(detail.enabled ? 'yes' : 'no', detail.enabled ? 'ok' : 'warn')],
            ['Build', detail.build || 'n/a'],
            ['Author', detail.author || 'n/a'],
            ['Needs restart', detail.needs_restart ? 'yes' : 'no'],
            ['Units', detail.enabled_units + ' enabled / ' + detail.unit_count + ' total'],
            ['Checksum', h('span', { class: 'mono break', text: (detail.checksum || '').slice(0, 24) + (detail.checksum_ok ? ' (ok)' : ' (changed)') })],
            ['Source', detail.source || 'n/a'],
            ['Description', detail.description || 'n/a'],
          ]));
          if (st.validationError) panel.appendChild(errorEl(st.validationError));
          else if (st.validating) panel.appendChild(loadingEl('Resolving units against the DEX index'));
          else if (st.validation) {
            const v = st.validation;
            panel.appendChild(h('div', { class: 'grid cols-auto summary-strip' },
              statEl('Resolvable', v.resolvable ? 'yes' : 'no', v.ok + ' of ' + v.total + ' units resolved', v.resolvable ? 'ok' : 'bad'),
              statEl('Unresolved', v.unresolved, v.disabled + ' disabled units', v.unresolved ? 'bad' : 'ok'),
              statEl('DEX build', (v.provenance || {}).version_name || 'n/a', (v.provenance || {}).artifact_kind || 'unknown', ''),
              statEl('DEX source', (v.provenance || {}).source || 'n/a', (v.provenance || {}).sha256 ? 'sha256 ' + String(v.provenance.sha256).slice(0, 12) : '', '')));
          }
          const unitRows = (detail.units || []).map(function (unit, index) {
            return { index: index, unit: unit, validation: validationFor(index) };
          });
          panel.appendChild(tableEl([
            { key: 'index', label: '#', numeric: true, className: 'tight' },
            { key: 'state', label: 'State', render: function (r) {
              const v = r.validation;
              const unitOn = r.unit.enabled !== false;
              if (!v) return badge(unitOn ? 'enabled' : 'disabled', unitOn ? 'info' : 'warn');
              const label = v.status === 'ok' && !unitOn ? 'disabled (ok)' : v.status;
              return badge(label, v.status === 'ok' ? (unitOn ? 'ok' : 'warn') : (unitOn ? 'bad' : 'warn'));
            } },
            { key: 'class', label: 'Class', render: function (r) { return h('span', { class: 'mono small break', text: r.unit.class || '' }); } },
            { key: 'method', label: 'Method', render: function (r) { return h('span', { class: 'mono small', text: (r.unit.method || '') + (r.unit.static ? ' (static)' : '') }); } },
            { key: 'signature', label: 'Signature', render: function (r) { return h('span', { class: 'mono small break', text: r.validation ? r.validation.signature : '' }); } },
            { key: 'detail', label: 'Detail', render: function (r) {
              return h('span', { class: 'small break', text: (r.validation && r.validation.detail) || r.unit.name || '' });
            } },
            { key: 'actions', label: '', render: function (r) {
              const unitOn = r.unit.enabled !== false;
              const btn = h('button', {
                class: 'btn small' + (unitOn ? '' : ' active'), type: 'button',
                onclick: function (ev) {
                  ev.stopPropagation();
                  busy(ev.currentTarget, async function () {
                    try {
                      await apiPost('/api/patches/unit', { id: st.selectedId, index: r.index, enabled: !unitOn });
                      toast('Unit ' + r.index + (unitOn ? ' disabled' : ' enabled'), 'ok');
                      await loadDetail(st.selectedId);
                      await loadList();
                    } catch (err) { failToast(err, 'patches.unit'); }
                  });
                },
              }, unitOn ? 'Disable' : 'Enable');
              return btn;
            } },
          ], unitRows, { maxHeight: '360px' }));
        }
        detailHost.appendChild(panel);
      }

      function drawGate() {
        clearEl(gateHost);
        const tdxInput = h('input', { type: 'text', placeholder: '/path/to/tdx.log (optional)', spellcheck: 'false', 'aria-label': 'tdx.log path' });
        const patchInput = h('input', { type: 'text', placeholder: 'remote patches.json (optional)', spellcheck: 'false', 'aria-label': 'Remote patches.json path' });
        const runBtn = h('button', {
          class: 'btn small primary', type: 'button',
          onclick: function (ev) {
            busy(ev.currentTarget, async function () {
              st.gateBusy = true;
              st.gateError = null;
              drawGate();
              try {
                const body = {};
                if (tdxInput.value.trim()) body.tdx_log = tdxInput.value.trim();
                if (patchInput.value.trim()) body.patches_file = patchInput.value.trim();
                st.gate = await apiPost('/api/doctor/gate', body);
              } catch (err) {
                st.gate = null;
                st.gateError = err;
                failToast(err, 'doctor.gate');
              }
              if (!view.isConnected) return;
              st.gateBusy = false;
              drawGate();
            });
          },
        }, 'Run gate');
        const panel = panelEl({
          title: 'Same-build gate',
          sub: 'DEX provenance vs installed package, patch units, hook markers and process freshness',
          actions: runBtn,
          flush: false,
        });
        panel.appendChild(h('div', { class: 'toolbar' },
          fieldEl('tdx.log path', tdxInput),
          fieldEl('Remote patches.json', patchInput)));
        if (st.gateBusy) panel.appendChild(loadingEl('Running same-build gate'));
        else if (st.gateError) panel.appendChild(errorEl(st.gateError));
        else if (!st.gate) panel.appendChild(h('span', { class: 'small muted', text: 'Run the gate after attaching or after refreshing the DEX index to confirm the running process matches the build and the patch files.' }));
        else {
          const g = st.gate;
          panel.appendChild(h('div', { class: 'grid cols-auto summary-strip' },
            statEl('Gate', g.ok ? 'ok' : 'attention needed', g.ok ? 'all checks passed or unknown' : 'attention: ' + (g.attention || []).join(', '), g.ok ? 'ok' : 'bad'),
            statEl('Checks', Object.keys(g.checks || {}).length, (g.unknown || []).length + ' unknown', ''),
            statEl('Checked', fmtIsoTime(g.checked_at ? new Date(g.checked_at * 1000).toISOString() : null), '', '')));
          const rows = Object.keys(g.checks || {}).map(function (name) {
            const item = g.checks[name] || {};
            return { name: name, item: item };
          });
          panel.appendChild(tableEl([
            { key: 'name', label: 'Check', className: 'mono' },
            { key: 'state', label: 'State', render: function (r) {
              const state = r.item.state || (r.item.ok === true ? 'ok' : (r.item.ok === false ? 'failed' : 'unknown'));
              return badge(state, r.item.ok === true ? 'ok' : (r.item.ok === false ? 'bad' : 'warn'));
            } },
            { key: 'detail', label: 'Detail', render: function (r) {
              const item = Object.assign({}, r.item);
              delete item.state;
              delete item.ok;
              return h('span', { class: 'mono small break', text: JSON.stringify(item) });
            } },
          ], rows));
        }
        gateHost.appendChild(panel);
      }

      function drawList() {
        clearEl(listHost);
        const pathInput = h('input', { type: 'text', placeholder: '/path/to/patch-export.json', spellcheck: 'false', 'aria-label': 'Patch file path' });
        const replaceBox = h('input', { type: 'checkbox', id: 'patch-replace' });
        const importBtn = h('button', {
          class: 'btn small primary', type: 'button',
          onclick: function (ev) {
            const target = pathInput.value.trim();
            if (!target) { toast('Enter a patch JSON path', 'warn'); return; }
            busy(ev.currentTarget, async function () {
              try {
                const r = await apiPost('/api/patches/import', { path: target, replace: replaceBox.checked });
                toast('Imported ' + (r.imported || []).length + ', updated ' + (r.updated || []).length + ', skipped ' + (r.skipped || []).length, 'ok');
                pathInput.value = '';
                await loadList();
              } catch (err) { failToast(err, 'patches.import'); }
            });
          },
        }, 'Import');
        const validateAllBtn = h('button', {
          class: 'btn small', type: 'button',
          onclick: function (ev) {
            busy(ev.currentTarget, async function () {
              try {
                const r = await apiPost('/api/patches/validate', {});
                toast(r.checked + ' patches checked: ' + (r.resolvable ? 'all resolvable' : 'some units unresolved'), r.resolvable ? 'ok' : 'warn');
                if (st.selectedId) await loadDetail(st.selectedId);
              } catch (err) { failToast(err, 'patches.validate'); }
            });
          },
        }, 'Validate all');
        const panel = panelEl({
          title: 'Patch bundles',
          sub: (st.patches.length ? st.patches.length + ' patches' : 'none imported') + (st.storeFile ? ' | ' + st.storeFile : ''),
          actions: [validateAllBtn, h('button', { class: 'btn small', type: 'button', onclick: function () { loadList(); } }, 'Refresh')],
          flush: true,
        });
        const importBar = h('div', { class: 'toolbar', style: { borderRadius: 0 } },
          fieldEl('Import JSON', pathInput),
          h('label', { class: 'check', style: { display: 'inline-flex', alignItems: 'center', gap: '6px' } }, replaceBox, h('span', { text: 'replace existing' })),
          importBtn);
        panel.appendChild(importBar);
        if (st.error) panel.appendChild(errorEl(st.error, loadList));
        else if (st.loading && !st.patches.length) panel.appendChild(loadingEl('Reading patch store'));
        else if (!st.patches.length) panel.appendChild(emptyEl('No patches imported', 'Import a FlexDroid patch export (a single object with a units array, or an array of such objects) to toggle patches, validate units against the DEX index, and include them in the build gate.'));
        else {
          panel.appendChild(tableEl([
            { key: 'name', label: 'Name', render: function (r) { return h('span', { class: 'break', text: r.name || r.id }); } },
            { key: 'enabled', label: 'Enabled', render: function (r) { return badge(r.enabled ? 'on' : 'off', r.enabled ? 'ok' : 'warn'); }, className: 'tight' },
            { key: 'units', label: 'Units', numeric: true, render: function (r) { return r.enabled_units + ' / ' + r.unit_count; } },
            { key: 'build', label: 'Build', render: function (r) { return r.build || 'n/a'; }, className: 'tight' },
            { key: 'checksum', label: 'Checksum', render: function (r) {
              return badge(r.checksum_ok ? 'ok' : 'changed', r.checksum_ok ? 'ok' : 'warn');
            }, className: 'tight' },
            { key: 'source', label: 'Source', render: function (r) { return h('span', { class: 'small muted break', text: r.source || '' }); } },
          ], st.patches, {
            rowKey: function (r) { return r.id; },
            selectedKey: st.selectedId,
            onRowClick: function (r) { st.selectedId = r.id; st.validation = null; st.validationError = null; loadDetail(r.id); drawList(); },
          }));
        }
        listHost.appendChild(panel);
      }

      async function loadList() {
        st.loading = true;
        try {
          const r = await apiGet('/api/patches');
          st.patches = r.patches || [];
          st.storeFile = r.file || null;
          st.error = null;
        } catch (err) {
          st.error = err;
          failToast(err, 'patches.list');
        }
        if (!view.isConnected) return;
        st.loading = false;
        drawAll();
      }

      async function loadDetail(id) {
        st.detailLoading = true;
        st.detailError = null;
        if (!st.selectedId) st.selectedId = id;
        drawList();
        drawDetail();
        try {
          st.detail = await apiGet('/api/patches/show', { id: id });
        } catch (err) {
          st.detail = null;
          st.detailError = err;
          failToast(err, 'patches.show');
        }
        if (!view.isConnected) return;
        st.detailLoading = false;
        drawDetail();
      }

      function drawAll() {
        drawList();
        drawDetail();
        drawGate();
      }

      const intro = panelEl({ title: 'Patch workflow' },
        h('span', { class: 'small muted', text: 'The patch store lives in $IRISW_HOME/patches.json. Validation resolves each unit class, method, signature and static flag against the active DEX index; the same-build gate combines DEX provenance, patch validation, hook markers from tdx.log and process start time vs patches.json mtime.' }));
      view.appendChild(intro);
      view.appendChild(listHost);
      view.appendChild(detailHost);
      view.appendChild(gateHost);
      drawAll();
      await loadList();
      drawAll();
    },
  };

  /* ====================================================================== */
  /* tdx.log                                                                */
  /* ====================================================================== */

  V.tdxlog = {
    title: 'tdx.log',
    subtitle: 'FlexDroid hook evidence, marker counts and build hints',
    group: 'Tools',
    async render(view) {
      clearEl(view);
      const st = {
        source: null, sizeBytes: null, importedAt: null, lineCount: 0,
        summary: null, entries: [], error: null, loading: false,
        search: '', marker: '',
        importing: false,
      };
      const bodyHost = h('div');
      const toolbarHost = h('div');

      function buildTone(build) {
        if (!build || !build.hint) return 'warn';
        if (build.hint === 'mixed') return 'bad';
        return 'ok';
      }

      function payloadText(payload) {
        const keys = Object.keys(payload || {});
        if (!keys.length) return '';
        return keys.map(function (k) { return k + '=' + payload[k]; }).join(' ');
      }

      function drawToolbar() {
        clearEl(toolbarHost);
        const pathInput = h('input', { type: 'text', placeholder: '/path/to/tdx.log', spellcheck: 'false', 'aria-label': 'tdx.log path' });
        const markerInput = h('input', { type: 'text', placeholder: 'marker filter (e.g. body-var)', spellcheck: 'false', 'aria-label': 'Marker filter' });
        const limitInput = h('input', { type: 'number', min: '1', max: '5000', value: '500', 'aria-label': 'Limit' });
        const importBtn = h('button', {
          class: 'btn small primary', type: 'button',
          onclick: function (ev) {
            const target = pathInput.value.trim();
            if (!target) { toast('Enter a tdx.log path', 'warn'); return; }
            busy(ev.currentTarget, async function () {
              st.importing = true;
              st.error = null;
              try {
                const r = await apiPost('/api/tdxlog/import', {
                  path: target,
                  marker: markerInput.value.trim() || undefined,
                  limit: Math.max(1, Math.min(5000, intVal(limitInput, 500))),
                });
                st.source = r.source;
                st.sizeBytes = r.size_bytes;
                st.importedAt = new Date().toISOString();
                st.lineCount = r.line_count;
                st.summary = r.summary;
                st.entries = r.entries || [];
                toast('Parsed ' + fmtNum(r.line_count) + ' lines, ' + fmtNum(st.entries.length) + ' shown', 'ok');
              } catch (err) {
                st.error = err;
                failToast(err, 'tdxlog.import');
              }
              if (!view.isConnected) return;
              st.importing = false;
              drawAll();
            });
          },
        }, 'Import');
        const refreshBtn = h('button', {
          class: 'btn small', type: 'button',
          onclick: function () {
            busy(refreshBtn, async function () { await loadSummary(); });
          },
        }, 'Refresh cached');
        toolbarHost.appendChild(panelEl({
          title: 'Import tdx.log',
          sub: 'Reads the file into a bounded snapshot; redaction does not apply to log payloads until exported',
          flush: false,
        },
          h('div', { class: 'toolbar', style: { padding: 0, border: 0 } },
            fieldEl('tdx.log path', pathInput),
            fieldEl('Marker', markerInput),
            fieldEl('Limit', limitInput),
            importBtn, refreshBtn)));
      }

      function drawBody() {
        clearEl(bodyHost);
        if (st.error) {
          bodyHost.appendChild(panelEl({ title: 'tdx.log' }, errorEl(st.error, function () { loadSummary(); })));
          return;
        }
        if (!st.summary) {
          bodyHost.appendChild(panelEl({ title: 'tdx.log evidence' },
            emptyEl('No tdx.log imported', 'Import a FlexDroid tdx.log to count hook markers, derive the build hint (v1 writes add=12; v2 randomises add=8..20) and inspect entries on a timeline.')));
          return;
        }
        const s = st.summary;
        const build = s.build || {};
        bodyHost.appendChild(h('div', { class: 'grid cols-auto summary-strip' },
          statEl('Lines', fmtNum(st.lineCount), st.source ? st.source.split('/').slice(-1)[0] : '', ''),
          statEl('Build hint', build.hint || 'unknown', build.unique && build.unique.length ? 'add values: ' + build.unique.join(', ') : 'no add= markers', buildTone(build)),
          statEl('Markers', Object.keys(s.markers || {}).length, Object.keys(s.markers || {}).slice(0, 4).join(', '), ''),
          statEl('Span', (s.first_ts || 'n/a') + ' -> ' + (s.last_ts || 'n/a'), st.sizeBytes ? fmtBytes(st.sizeBytes) : '', '')));

        const markers = Object.keys(s.markers || {}).map(function (name) { return { name: name, count: s.markers[name] }; });
        bodyHost.appendChild(panelEl({ title: 'Markers', sub: markers.length + ' distinct markers', flush: true },
          markers.length
            ? tableEl([
                { key: 'name', label: 'Marker', className: 'mono' },
                { key: 'count', label: 'Count', numeric: true },
              ], markers)
            : emptyEl('No markers found')));

        const markerNames = markers.map(function (m) { return m.name; });
        const markerSel = h('select', { 'aria-label': 'Marker filter' },
          [['', 'all markers']].concat(markerNames.map(function (m) { return [m, m]; })).map(function (p) {
            return h('option', { value: p[0], selected: st.marker === p[0] }, p[1]);
          }));
        markerSel.addEventListener('change', function () { st.marker = markerSel.value; drawEntries(); });
        const searchInput = h('input', { type: 'search', placeholder: 'filter entries', value: st.search, 'aria-label': 'Entry text filter' });
        searchInput.addEventListener('input', function () { st.search = searchInput.value.trim(); drawEntries(); });
        const exportPath = h('input', { type: 'text', placeholder: '/path/to/output.json', spellcheck: 'false', 'aria-label': 'Export path' });
        function exportBtn(fmt) {
          return h('button', {
            class: 'btn small', type: 'button',
            onclick: function (ev) {
              const out = exportPath.value.trim();
              if (!out) { toast('Enter an export path', 'warn'); return; }
              busy(ev.currentTarget, async function () {
                try {
                  const r = await apiPost('/api/tdxlog/export', { output: out, format: fmt, marker: st.marker || undefined });
                  toast('Exported ' + r.entries + ' entries as ' + r.format.toUpperCase() + ' to ' + r.path, 'ok');
                } catch (err) { failToast(err, 'tdxlog.export'); }
              });
            },
          }, 'Export ' + fmt.toUpperCase());
        }
        const entriesHost = h('div');
        bodyHost.appendChild(panelEl({
          title: 'Entries',
          sub: st.entries.length + ' loaded (cached tail is capped at 200 after reload)',
          flush: true,
        },
          h('div', { class: 'toolbar', style: { borderRadius: 0 } },
            fieldEl('Marker', markerSel),
            fieldEl('Search', searchInput),
            fieldEl('Export path', exportPath),
            exportBtn('json'), exportBtn('csv')),
          entriesHost));

        function drawEntries() {
          clearEl(entriesHost);
          const needle = st.search.toLowerCase();
          const rows = (st.entries || []).filter(function (e) {
            if (st.marker && (e.marker || '') !== st.marker) return false;
            if (needle) {
              const hay = ((e.text || '') + ' ' + payloadText(e.payload) + ' ' + (e.marker || '')).toLowerCase();
              if (hay.indexOf(needle) === -1) return false;
            }
            return true;
          }).slice().reverse();
          if (!st.entries.length) {
            entriesHost.appendChild(emptyEl('No entries in this import', 'Try a higher limit or clear the marker filter on import.'));
            return;
          }
          if (!rows.length) {
            entriesHost.appendChild(emptyEl('No entries match the filter'));
            return;
          }
          entriesHost.appendChild(tableEl([
            { key: 'ts', label: 'Time', render: function (r) { return r.ts || 'n/a'; }, className: 'mono tight' },
            { key: 'marker', label: 'Marker', render: function (r) { return r.marker ? badge(r.marker, 'info') : h('span', { class: 'muted small', text: '(none)' }); } },
            { key: 'payload', label: 'Payload', render: function (r) { return h('span', { class: 'mono small break', text: payloadText(r.payload) }); } },
            { key: 'text', label: 'Text', render: function (r) { return h('span', { class: 'small break', text: r.text || '' }); } },
          ], rows, { maxHeight: '460px' }));
        }
        drawEntries();
      }

      function drawAll() {
        drawToolbar();
        drawBody();
      }

      async function loadSummary() {
        st.loading = true;
        try {
          const r = await apiGet('/api/tdxlog/summary');
          if (r.available) {
            st.source = r.source;
            st.sizeBytes = r.size_bytes;
            st.importedAt = r.imported_at ? new Date(r.imported_at * 1000).toISOString() : null;
            st.lineCount = r.line_count || 0;
            st.summary = r.summary;
            st.entries = r.entries || [];
          } else {
            st.summary = null;
            st.entries = [];
          }
          st.error = null;
        } catch (err) {
          st.error = err;
          failToast(err, 'tdxlog.summary');
        }
        if (!view.isConnected) return;
        st.loading = false;
        drawAll();
      }

      drawAll();
      await loadSummary();
    },
  };
})();
