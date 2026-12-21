/* Views: Overview, Runtime, Discovery, Hooks, Objects. */
(function () {
  'use strict';
  const V = App.views;

  function settled(results, index) {
    const r = results[index];
    return r.status === 'fulfilled' ? { value: r.value, error: null } : { value: null, error: r.reason };
  }

  function errorOrMissing(error, fallback) {
    return error ? 'error: ' + errMessage(error) : fallback;
  }

  /* ====================================================================== */
  /* Overview                                                               */
  /* ====================================================================== */

  V.overview = {
    title: 'Overview',
    subtitle: 'Device, target package, runtime and snapshots',
    group: 'Inspect',
    async render(view) {
      clearEl(view);
      view.appendChild(loadingEl('Collecting device, package and snapshot state'));
      const results = await Promise.allSettled([
        apiGet('/api/overview'),
        apiGet('/api/device'),
        apiGet('/api/package'),
        apiGet('/api/logs', { level: 'error', limit: 8 }),
      ]);
      if (!view.isConnected) return;
      const ov = settled(results, 0);
      const dev = settled(results, 1);
      const pkg = settled(results, 2);
      const logs = settled(results, 3);
      const overview = ov.value;
      const device = dev.value;
      const packageData = pkg.value;
      const logData = logs.value;
      if (device) App.state.device = device;
      clearEl(view);

      const runtime = overview ? overview.runtime : null;
      const target = overview ? overview.target : null;
      const attached = !!(runtime && runtime.attached);
      const snapshots = overview ? overview.snapshots : {};
      const dex = overview ? overview.dex : null;
      const snapCount = Object.values(snapshots).filter(function (s) { return s.exists; }).length;

      if (ov.error) view.appendChild(errorEl(ov.error, App.reload));
      if (dev.error) view.appendChild(issueNote('Device facts unavailable: ' + errMessage(dev.error), 'bad'));
      if (pkg.error) view.appendChild(issueNote('Package facts unavailable: ' + errMessage(pkg.error), 'bad'));

      const info = packageData ? packageData.info : null;
      const pkgError = info && info.error ? info.error : (pkg.error ? errMessage(pkg.error) : null);
      view.appendChild(h('div', { class: 'grid cols-auto summary-strip' },
        statEl('Root', device ? (device.root ? 'available' : 'denied') : 'unknown',
          device ? (device.root_manager || 'manager n/a') + ' / SELinux ' + (device.selinux || 'n/a') : 'root helper failed',
          device && device.root ? 'ok' : 'bad'),
        statEl('Device', device ? ((device.manufacturer || '') + ' ' + (device.model || '')).trim() : 'unknown',
          device ? 'Android ' + (device.android || '?') + ' / SDK ' + (device.sdk || '?') : '', ''),
        statEl('Target app', info && !pkgError ? (info.version_name || 'unknown') : 'unavailable',
          info && !pkgError
            ? (info.package || (target && target.package) || '') + ' [user ' + (info.user_id !== undefined && info.user_id !== null ? info.user_id : (target ? target.user_id : 0)) + '] / uid ' + info.uid + ' / targetSdk ' + info.target_sdk
            : (pkgError || ''), info && !pkgError ? '' : 'warn'),
        statEl('Runtime', attached ? 'attached' : 'detached',
          attached ? 'pid ' + runtime.pid + ' / ' + fmtSeconds(runtime.uptime_seconds || 0) : 'no live session', attached ? 'ok' : ''),
        statEl('Injector', device ? (device.injector_present === 'yes' ? 'staged' : 'missing') : 'unknown',
          '/data/local/tmp/irisw/frida-inject', device && device.injector_present === 'yes' ? 'ok' : 'warn'),
        statEl('Snapshots', snapCount + ' / ' + Object.keys(snapshots).length,
          snapCount ? Object.values(snapshots).filter(function (s) { return s.exists && s.freshness === 'stale'; }).length + ' stale; snapshots are not live' : 'refresh to collect', snapCount === Object.keys(snapshots).length && snapCount > 0 ? 'ok' : 'warn')
      ));

      const quick = h('div', { class: 'btn-row' });
      const attachBtn = h('button', {
        class: 'btn small primary', type: 'button',
        onclick: function () {
          busy(attachBtn, async function () {
            try {
              const r = attached ? await apiPost('/api/runtime/detach', {}) : await apiPost('/api/runtime/attach', {});
              toast(attached ? 'Runtime detached' : 'Attached to pid ' + r.pid, 'ok');
              App.reload();
            } catch (err) { failToast(err, 'overview.runtime'); }
          });
        },
      }, attached ? 'Detach runtime' : 'Attach runtime');
      const refreshDbBtn = h('button', {
        class: 'btn small', type: 'button',
        onclick: function () {
          busy(refreshDbBtn, async function () {
            try {
              const r = await apiPost('/api/db/refresh', {});
              const ok = Object.values(r.databases).filter(function (d) { return d.ok; }).length;
              const total = Object.keys(r.databases).length;
              if (ok === total) toast('Refreshed ' + ok + ' snapshots', 'ok');
              else failToast(new Error('Refreshed ' + ok + ' of ' + total + ' snapshots; see Database tab'), 'overview.db');
              App.reload();
            } catch (err) { failToast(err, 'overview.db'); }
          });
        },
      }, 'Refresh snapshots');
      const buildDexBtn = h('button', {
        class: 'btn small', type: 'button',
        onclick: function () {
          busy(buildDexBtn, async function () {
            try {
              const r = await apiPost('/api/dex/build', {});
              toast('Indexed ' + fmtNum(r.summary.class_count) + ' classes in ' + fmtSeconds(r.summary.build_seconds), 'ok');
              App.reload();
            } catch (err) { failToast(err, 'overview.dex'); }
          });
        },
      }, dex ? 'Rebuild DEX index' : 'Build DEX index');
      const reportBtn = h('button', {
        class: 'btn small', type: 'button',
        onclick: function () {
          busy(reportBtn, async function () {
            try {
              const r = await apiPost('/api/reports/generate', {});
              toast('Report ' + r.id + ' generated', 'ok');
              App.reload();
            } catch (err) { failToast(err, 'overview.report'); }
          });
        },
      }, 'Generate report');
      const compatBtn = h('button', {
        class: 'btn small', type: 'button',
        onclick: function () {
          busy(compatBtn, async function () {
            try {
              const r = await apiGet('/api/compat', {});
              toast('Compatibility: ' + r.summary.present + ' present, ' + r.summary.absent + ' absent, ' + r.summary.unknown + ' unknown', 'ok');
              location.hash = '#/compatibility';
            } catch (err) { failToast(err, 'overview.compat'); }
          });
        },
      }, 'Evaluate compatibility');
      quick.appendChild(attachBtn);
      quick.appendChild(refreshDbBtn);
      quick.appendChild(buildDexBtn);
      quick.appendChild(reportBtn);
      quick.appendChild(compatBtn);
      view.appendChild(panelEl({ title: 'Actions', sub: 'Each button calls the backend directly' }, quick));

      const snapRows = Object.values(snapshots).map(function (s) {
        return {
          database: s.database,
          exists: s.exists,
          size_bytes: s.size_bytes,
          mtime: s.mtime,
          freshness: s.freshness,
          age_seconds: s.age_seconds,
        };
      });
      const snapPanel = panelEl({ title: 'Snapshots', sub: 'Root-copied, read-only working copies. Snapshot state is not live.', flush: true, class: 'span-2' },
        snapRows.length
          ? tableEl([
              { key: 'database', label: 'Database', className: 'mono tight' },
              { key: 'exists', label: 'State', render: function (r) { return r.exists ? badge('ready', 'ok') : badge('missing', 'warn'); } },
              { key: 'freshness', label: 'Freshness', render: function (r) { return r.exists ? badge(r.freshness || 'unknown', r.freshness === 'fresh' ? 'ok' : 'warn') : ''; } },
              { key: 'age_seconds', label: 'Age', render: function (r) { return r.age_seconds === null || r.age_seconds === undefined ? '' : fmtSeconds(r.age_seconds); } },
              { key: 'size_bytes', label: 'Size', numeric: true, render: function (r) { return r.exists ? fmtBytes(r.size_bytes) : ''; } },
              { key: 'mtime', label: 'Copied', render: function (r) { return r.exists ? fmtEpochSec(r.mtime) : ''; } },
            ], snapRows)
          : emptyEl('No snapshot records'));

      const dexPanel = panelEl({ title: 'Class discovery', sub: 'Static DEX index of the WhatsApp base APK' },
        dex
          ? defsEl([
              ['Classes', fmtNum(dex.class_count)],
              ['DEX files', (dex.dex_files || []).join(', ')],
              ['APK size', fmtBytes(dex.apk_size)],
              ['Built', fmtEpochSec(dex.built_at)],
            ])
          : emptyEl('DEX index not built', 'Build the index from the APK to search class, method and field names without touching the live process.'));

      const kb = overview ? overview.knowledge : null;
      const kbPanel = panelEl({ title: 'Knowledge base', sub: 'Version anchors and known limits' },
        kb
          ? defsEl([
              ['Reference build', (kb.reference_build && kb.reference_build.version_name) || 'n/a'],
              ['Anchors', String(kb.anchors)],
              ['Documented limits', String(kb.limits)],
              ['Updated', kb.updated || 'n/a'],
            ])
          : emptyEl('Knowledge base unavailable'));

      const events = logData ? logData.events : [];
      const errorPanel = panelEl({
        title: 'Recent errors',
        sub: logs.error ? errMessage(logs.error) : (logData && logData.stats ? logData.stats.errors + ' in event log' : ''),
        actions: h('button', { class: 'btn small', type: 'button', onclick: function () { location.hash = '#/logs'; } }, 'Open logs'),
      },
        events.length
          ? tableEl([
              { key: 'time', label: 'Time', render: function (r) { return fmtIsoTime(r.time); }, className: 'tight' },
              { key: 'kind', label: 'Kind', className: 'mono' },
              { key: 'message', label: 'Message', render: function (r) { return h('span', { class: 'break', text: r.message }); } },
            ], events)
          : emptyEl('No errors in the event log'));

      const processes = packageData && packageData.processes ? packageData.processes : [];
      const procPanel = panelEl({ title: 'Target processes', sub: processes.length ? processes.length + ' running' : '' }, processTable(processes));

      view.appendChild(h('div', { class: 'grid cols-2' },
        snapPanel,
        h('div', { class: 'stack-cards' }, dexPanel, kbPanel),
        procPanel,
        errorPanel));

      if (overview) {
        view.appendChild(h('div', { class: 'footer-note mono' },
          (target ? 'target ' + target.label + ' | ' : '') +
          'home ' + overview.paths.home + ' | events ' + overview.events.total + ' | scripts ' + overview.scripts.total + ' (' + overview.scripts.builtin + ' built-in) | plugins ' + overview.plugins.loaded + '/' + overview.plugins.total + ' loaded'));
      }
    },
  };

  /* ====================================================================== */
  /* Runtime                                                                */
  /* ====================================================================== */

  V.runtime = {
    title: 'Runtime',
    subtitle: 'Attach, inspect and call the in-process Frida agent',
    group: 'Inspect',
    async render(view) {
      clearEl(view);
      let lastResult = null;
      let selectedPid = '';
      let callMethod = 'runtime.info';
      const content = h('div');
      view.appendChild(content);

      async function load() {
        if (!lastResult) {
          clearEl(content);
          content.appendChild(loadingEl('Reading runtime status'));
        }
        const results = await Promise.allSettled([apiGet('/api/runtime/status'), apiGet('/api/package')]);
        if (!view.isConnected) return;
        const st = settled(results, 0);
        const pk = settled(results, 1);
        if (st.error) {
          clearEl(content);
          content.appendChild(errorEl(st.error, load));
          return;
        }
        draw(st.value, pk.value, pk.error);
      }

      async function call(label, fn, btn) {
        await busy(btn, async function () {
          try {
            const data = await fn();
            lastResult = { label: label, data: data };
          } catch (err) {
            lastResult = { label: label, error: err };
            failToast(err, 'runtime.' + label);
          }
        });
        load();
      }

      function draw(status, pkgData, pkgError) {
        clearEl(content);
        const attached = !!status.attached;
        const hello = status.hello || {};
        App.state.runtimePid = status.pid || null;
        const processes = pkgData && pkgData.processes ? pkgData.processes : [];
        App.state.runtimeTarget = attached
          ? ((status.hello && status.hello.processName) || (processes.find(function (p) { return String(p.pid) === String(status.pid); }) || {}).name || 'pid ' + status.pid)
          : 'selected WhatsApp process';

        const pidSelect = h('select', { 'aria-label': 'Target process' },
          h('option', { value: '', selected: selectedPid === '' }, 'auto (prefer main process for selected target)'),
          processes.map(function (p) {
            return h('option', { value: String(p.pid), selected: selectedPid === String(p.pid) }, 'pid ' + p.pid + '  ' + p.user + '  ' + p.name);
          }));
        pidSelect.addEventListener('change', function () { selectedPid = pidSelect.value; });
        const attachBtn = h('button', {
          class: 'btn small primary', type: 'button', disabled: attached,
          onclick: function () {
            busy(attachBtn, async function () {
              try {
                const body = selectedPid ? { pid: parseInt(selectedPid, 10) } : {};
                const r = await apiPost('/api/runtime/attach', body);
                lastResult = { label: 'Attach result', data: r };
                toast('Attached to pid ' + r.pid, 'ok');
              } catch (err) {
                lastResult = { label: 'Attach failed', error: err };
                failToast(err, 'runtime.attach');
              }
            });
            load();
          },
        }, 'Attach');
        const detachBtn = h('button', {
          class: 'btn small', type: 'button', disabled: !attached,
          onclick: function () {
            busy(detachBtn, async function () {
              try {
                const r = await apiPost('/api/runtime/detach', {});
                lastResult = { label: 'Detach result', data: r };
                toast('Runtime detached', 'ok');
              } catch (err) {
                lastResult = { label: 'Detach failed', error: err };
                failToast(err, 'runtime.detach');
              }
            });
            load();
          },
        }, 'Detach');
        const refreshBtn = h('button', { class: 'btn small', type: 'button', onclick: function () { load(); } }, 'Refresh');

        const sessionDefs = [
          ['State', attached ? badge('attached', 'ok') : badge('detached', '')],
          ['PID', status.pid === null || status.pid === undefined ? 'n/a' : String(status.pid)],
          ['Uptime', attached ? fmtSeconds(status.uptime_seconds || 0) : 'n/a'],
          ['Injector process', status.injector_alive === null || status.injector_alive === undefined ? 'n/a' : (status.injector_alive ? 'running' : 'exited')],
          ['Agent bundle', h('span', { class: 'mono break', text: (status.agent_bundle || 'n/a') + (status.agent_bundle_sha256 ? '  sha256 ' + status.agent_bundle_sha256.slice(0, 16) + '...' : '') })],
          ['Injector log', h('span', { class: 'mono break', text: status.log_path || 'n/a' })],
          ['Last error', status.last_error ? h('span', { class: 'break', text: status.last_error }) : 'none'],
        ];
        const sessionPanel = panelEl({
          title: 'Session',
          actions: [refreshBtn],
        },
          h('div', { class: 'form-inline', style: { marginBottom: '10px' } },
            fieldEl('Target process', pidSelect),
            attachBtn,
            detachBtn),
          pkgError ? issueNote('Process list unavailable: ' + errMessage(pkgError), 'bad') : null,
          defsEl(sessionDefs));

        const callButtons = h('div', { class: 'btn-row' });
        function addCall(label, apiPath, method) {
          const btn = h('button', {
            class: 'btn small', type: 'button', disabled: !attached,
            onclick: function () {
              call(label, function () { return api(method, apiPath, { body: method === 'GET' ? undefined : {} }); }, btn);
            },
          }, label);
          callButtons.appendChild(btn);
        }
        addCall('Ping', '/api/runtime/ping', 'POST');
        addCall('runtime.info', '/api/runtime/info', 'GET');
        addCall('Selftest bundle', '/api/runtime/selftest', 'POST');
        addCall('Java stack', '/api/runtime/java-stack', 'POST');

        const methodSelect = h('select', { 'aria-label': 'Agent method' },
          ['runtime.ping', 'runtime.info', 'runtime.javaStack', 'selftest.bundle', 'classes.exists', 'classes.inspect', 'classes.loaded',
            'hooks.add', 'hooks.list', 'hooks.remove', 'hooks.clear', 'hooks.history', 'hooks.status', 'objects.list', 'objects.inspect', 'objects.clear',
            'java.invoke', 'java.refs', 'java.release', 'java.clear']
            .map(function (m) { return h('option', { value: m, selected: m === callMethod }, m); }));
        methodSelect.addEventListener('change', function () { callMethod = methodSelect.value; });
        const paramsArea = h('textarea', { class: 'code', rows: 4, spellcheck: 'false', placeholder: '{"name": "android.os.Bundle", "methodNames": ["putString"]}' });
        const timeoutInput = h('input', { type: 'number', min: '1', max: '120', step: '1', value: '25', style: { width: '80px' }, 'aria-label': 'Timeout seconds' });
        const callError = h('div', { class: 'form-error' });
        const rawCallBtn = h('button', {
          class: 'btn small primary', type: 'button', disabled: !attached,
          onclick: function () {
            clearEl(callError);
            const parsed = paramsArea.value.trim() ? parseJsonInput(paramsArea.value) : { ok: true, value: {} };
            if (!parsed.ok) { callError.textContent = 'Params are not valid JSON: ' + parsed.error; return; }
            if (parsed.value === null || typeof parsed.value !== 'object' || Array.isArray(parsed.value)) {
              callError.textContent = 'Params must be a JSON object';
              return;
            }
            const body = { method: callMethod, params: parsed.value, timeout: parseInt(timeoutInput.value, 10) || 25 };
            call('runtime.call ' + callMethod, function () { return apiPost('/api/runtime/call', body); }, rawCallBtn);
          },
        }, 'Run call');

        const callsPanel = panelEl({
          title: 'Agent calls',
          sub: attached ? 'Session pid ' + status.pid : 'Attach first; calls are disabled while detached',
        },
          h('div', { style: { marginBottom: '10px' } }, callButtons),
          h('div', { class: 'form-grid' },
            fieldEl('Method', methodSelect),
            fieldEl('Timeout (s)', timeoutInput),
            fieldEl('Params (JSON object)', paramsArea, 'The method receives this object as params.', 'wide')),
          h('div', { class: 'row', style: { marginTop: '8px' } }, rawCallBtn),
          callError);

        const resultPanel = panelEl({ title: 'Last result', sub: lastResult ? lastResult.label : '' },
          lastResult
            ? (lastResult.error ? errorEl(lastResult.error) : dataView(lastResult.data, { depth: 2 }))
            : emptyEl('No call executed yet', 'Attach to a process and run a call; the decoded reply appears here.'));

        const helloPanel = attached
          ? panelEl({ title: 'Agent hello', sub: 'Handshake metadata' }, dataView(hello, { depth: 2 }))
          : null;

        const methodRows = [
          ['runtime.ping', 'verified', 'Round-trip health check.'],
          ['runtime.info', 'verified', 'Process name, application class and runtime counters.'],
          ['selftest.bundle', 'verified', 'Creates a Bundle, calls putString and getString, returns both values.'],
          ['runtime.javaStack', 'verified', 'Current Java stack of the agent thread.'],
          ['classes.exists', 'verified', 'Checks Java.use for a class name.'],
          ['classes.inspect', 'verified', 'Lists declared method overloads through wrapper metadata; optional host method-name hints.'],
          ['classes.loaded', 'experimental', 'Enumerates loaded classes by prefix; pauses the target for several seconds.'],
          ['hooks.add / list / remove / clear', 'verified', 'Observe, skip and crash modes with argument, return and stack capture.'],
          ['hooks.history / status', 'verified', 'Bounded hook record history and counters.'],
          ['objects.list', 'verified', 'Lists captured this/argument references.'],
          ['objects.inspect', 'experimental', 'Field reading is disabled unless IRISW_EXPERIMENTAL_OBJECT_FIELDS=1; bridge field access SIGSEGVed this ART build.'],
          ['java.invoke / refs / release / clear', 'experimental', 'Overload-checked constructor, static and instance calls with bounded object handles; fields are never read.'],
        ];
        const refPanel = panelEl({ title: 'Agent method reference', flush: true, class: 'span-full' },
          tableEl([
            { key: '0', label: 'Method', className: 'mono tight' },
            { key: '1', label: 'Status', render: function (r) { return badge(r[1], r[1] === 'verified' ? 'ok' : 'warn'); } },
            { key: '2', label: 'Notes' },
          ], methodRows));

        content.appendChild(h('div', { class: 'grid cols-2' }, sessionPanel, callsPanel));
        content.appendChild(resultPanel);
        if (helloPanel) content.appendChild(helloPanel);
        content.appendChild(refPanel);
      }

      await load();
    },
  };

  /* ====================================================================== */
  /* Discovery                                                              */
  /* ====================================================================== */

  V.discovery = {
    title: 'Discovery',
    subtitle: 'Static DEX index and live class inspection',
    group: 'Inspect',
    async render(view) {
      clearEl(view);
      const st = {
        index: null,
        results: null,
        resultsLoading: false,
        resultsError: null,
        query: '',
        limit: 80,
        inspectName: null,
        inspect: null,
        inspectError: null,
        inspectLoading: false,
        inspectTab: 'dex',
        live: null,
        liveError: null,
        liveLoading: false,
      };
      let searchInput, resultsBox, inspectBox, liveBox, indexBox;

      async function loadIndex() {
        try {
          const s = await apiGet('/api/dex/status');
          st.index = s.indexed ? s.summary : null;
        } catch (err) {
          st.index = null;
        }
        if (!view.isConnected) return;
        drawIndex();
      }

      function drawIndex() {
        clearEl(indexBox);
        if (st.index) {
          indexBox.appendChild(h('span', { class: 'small muted' },
            fmtNum(st.index.class_count) + ' classes | ' + (st.index.dex_files || []).length + ' DEX files | built ' + fmtEpochSec(st.index.built_at) + ' | ' + fmtBytes(st.index.apk_size)));
        } else {
          indexBox.appendChild(h('span', { class: 'small muted', text: 'DEX index not built. Search builds it on demand or press Build index.' }));
        }
      }

      async function runSearch() {
        st.resultsLoading = true;
        st.resultsError = null;
        drawResults();
        try {
          const r = await apiGet('/api/classes/search', { q: st.query, limit: st.limit });
          st.results = r.results;
          st.count = r.count;
          st.index = r.index;
        } catch (err) {
          st.resultsError = err;
        }
        st.resultsLoading = false;
        if (!view.isConnected) return;
        drawIndex();
        drawResults();
      }

      function drawResults() {
        clearEl(resultsBox);
        if (st.resultsLoading) { resultsBox.appendChild(loadingEl('Searching the DEX index')); return; }
        if (st.resultsError) { resultsBox.appendChild(errorEl(st.resultsError, runSearch)); return; }
        if (!st.results) {
          resultsBox.appendChild(emptyEl('Search class names', 'Case-insensitive match on the full class name. Example: SendE2EMessageJob or com.whatsapp.jobqueue.'));
          return;
        }
        if (!st.results.length) {
          resultsBox.appendChild(emptyEl('No classes matched', 'Try a shorter token or check the package prefix.'));
          return;
        }
        resultsBox.appendChild(tableEl([
          { key: 'name', label: 'Class', className: 'mono break' },
          { key: 'dex', label: 'DEX', className: 'mono tight' },
        ], st.results, {
          rowKey: function (r) { return r.name; },
          selectedKey: st.inspectName,
          onRowClick: function (r) { runInspect(r.name); },
        }));
        resultsBox.appendChild(h('div', { class: 'footer-note', text: 'Showing ' + fmtNum(st.results.length) + ' of up to ' + fmtNum(st.limit) + ' results, best matches first. Select a row to inspect it.' }));
      }

      async function runInspect(name) {
        st.inspectName = name;
        st.inspectLoading = true;
        st.inspectError = null;
        st.inspect = null;
        st.inspectTab = 'dex';
        drawResults();
        drawInspect();
        try {
          const r = await apiPost('/api/classes/inspect', { name: name, source: 'auto' });
          st.inspect = r;
          st.inspectTab = r.sources && r.sources.dex ? 'dex' : (r.sources && r.sources.live ? 'live' : 'raw');
        } catch (err) {
          st.inspectError = err;
        }
        st.inspectLoading = false;
        if (!view.isConnected) return;
        drawInspect();
      }

      async function inspectLive(name) {
        st.inspectName = name;
        st.inspectLoading = true;
        st.inspectError = null;
        st.inspect = null;
        st.inspectTab = 'live';
        drawInspect();
        try {
          const r = await apiPost('/api/classes/inspect', { name: name, source: 'live' });
          st.inspect = r;
        } catch (err) {
          st.inspectError = err;
        }
        st.inspectLoading = false;
        drawInspect();
      }

      function dexDetail(detail) {
        const methodRows = (detail.methods || []).map(function (m) {
          return {
            signature: m.signature,
            name: m.name,
            returns: m.return_type,
            parameters: (m.parameters || []).join(', '),
            access: (m.access || []).join(' '),
            static: m.static,
          };
        });
        const fieldRows = (detail.fields || []).map(function (f) {
          return { name: f.name, type: f.type, static: f.static, access: (f.access || []).join(' ') };
        });
        return h('div', { class: 'stack' },
          defsEl([
            ['Descriptor', h('span', { class: 'mono', text: detail.descriptor || 'n/a' })],
            ['DEX file', h('span', { class: 'mono', text: detail.dex || 'n/a' })],
            ['Superclass', h('span', { class: 'mono', text: detail.superclass || 'n/a' })],
            ['Interfaces', (detail.interfaces || []).length ? h('span', { class: 'mono break', text: detail.interfaces.join(', ') }) : 'none'],
            ['Access', (detail.access || []).join(' ') || 'n/a'],
            ['Source file', detail.source_file || 'n/a'],
          ]),
          h('div', null,
            h('div', { class: 'micro', style: { marginBottom: '4px' }, text: 'Methods (' + methodRows.length + ')' }),
            methodRows.length
              ? tableEl([
                  { key: 'signature', label: 'Signature', className: 'mono break' },
                  { key: 'access', label: 'Access', className: 'small' },
                ], methodRows, { maxHeight: '320px' })
              : emptyEl('No methods in class_data')),
          h('div', null,
            h('div', { class: 'micro', style: { marginBottom: '4px' }, text: 'Fields (' + fieldRows.length + ')' }),
            fieldRows.length
              ? tableEl([
                  { key: 'name', label: 'Name', className: 'mono' },
                  { key: 'type', label: 'Type', className: 'mono break' },
                  { key: 'static', label: 'Static', render: function (r) { return r.static ? 'yes' : 'no'; } },
                  { key: 'access', label: 'Access', className: 'small' },
                ], fieldRows, { maxHeight: '260px' })
              : emptyEl('No fields in class_data')));
      }

      function liveDetail(live) {
        const rows = [];
        for (const m of live.methods || []) {
          for (const ov of m.overloads || []) {
            rows.push({
              name: m.name,
              signature: ov.signature || (m.name + '(' + ((ov.argumentTypes || []).join(',')) + ')' + (ov.returnType || '')),
              args: (ov.argumentTypes || []).join(', '),
              returns: ov.returnType || '',
            });
          }
        }
        return h('div', { class: 'stack' },
          issueNote(live.note || 'Live overload inspection uses wrapper metadata only.', 'info'),
          defsEl([
            ['Method source', live.methodSource || 'n/a'],
            ['Overloads', String(rows.length)],
            ['Possibly incomplete', live.possiblyIncomplete ? 'yes' : 'no'],
            ['Skipped entries', String((live.skipped || []).length)],
          ]),
          rows.length
            ? tableEl([
                { key: 'signature', label: 'Signature', className: 'mono break' },
                { key: 'args', label: 'Arguments', className: 'mono small break' },
                { key: 'returns', label: 'Returns', className: 'mono small' },
              ], rows, { maxHeight: '340px' })
            : emptyEl('No overloads resolved'),
          (live.skipped || []).length
            ? h('details', null, h('summary', { class: 'small muted', text: 'Skipped entries (' + live.skipped.length + ')' }),
                dataView(live.skipped, { depth: 1 }))
            : null);
      }

      function drawInspect() {
        clearEl(inspectBox);
        if (st.inspectLoading) { inspectBox.appendChild(loadingEl('Inspecting ' + st.inspectName)); return; }
        if (!st.inspectName) {
          inspectBox.appendChild(emptyEl('No class selected', 'Pick a class from the search results to see its DEX members and, when attached, its live overloads.'));
          return;
        }
        const header = h('div', { class: 'row', style: { marginBottom: '8px' } },
          h('span', { class: 'mono strong break', text: st.inspectName }));
        const detail = st.inspect;
        const sourceButtons = h('div', { class: 'btn-row', style: { marginBottom: '8px' } });
        if (detail) {
          const sources = detail.sources || {};
          if (sources.dex) header.appendChild(badge('DEX', 'info'));
          if (sources.live) header.appendChild(badge('live', 'ok'));
          if (!detail.live_available) header.appendChild(badge('not attached', 'warn'));
          const tabs = [];
          if (sources.dex) tabs.push({ id: 'dex', label: 'DEX' });
          if (sources.live) tabs.push({ id: 'live', label: 'Live' });
          tabs.push({ id: 'raw', label: 'Combined JSON' });
          if (!tabs.some(function (t) { return t.id === st.inspectTab; })) st.inspectTab = tabs[0].id;
          inspectBox.appendChild(header);
          inspectBox.appendChild(tabsEl(tabs, st.inspectTab, function (id) { st.inspectTab = id; drawInspect(); }));
          const bodyHost = h('div', { style: { marginTop: '10px' } });
          if (st.inspectTab === 'dex' && sources.dex) bodyHost.appendChild(dexDetail(sources.dex));
          else if (st.inspectTab === 'live' && sources.live) bodyHost.appendChild(liveDetail(sources.live));
          else bodyHost.appendChild(dataView(detail, { depth: 2 }));
          if (detail.errors && Object.keys(detail.errors).length) {
            bodyHost.appendChild(issueNote('Source errors: ' + Object.keys(detail.errors).map(function (k) { return k + ': ' + detail.errors[k]; }).join(' | '), 'info'));
          }
          inspectBox.appendChild(bodyHost);
          const liveBtn = h('button', {
            class: 'btn small', type: 'button',
            onclick: function () { busy(liveBtn, async function () { await inspectLive(st.inspectName); }); },
          }, 'Inspect live overloads');
          sourceButtons.appendChild(liveBtn);
          inspectBox.appendChild(h('div', { style: { marginTop: '10px' } }, sourceButtons));
        } else {
          inspectBox.appendChild(header);
          if (st.inspectError) inspectBox.appendChild(errorEl(st.inspectError, function () { runInspect(st.inspectName); }));
        }
      }

      async function runLoaded() {
        st.liveLoading = true;
        st.liveError = null;
        drawLive();
        const prefix = liveBox._prefix ? liveBox._prefix.value : 'com.whatsapp';
        const limit = liveBox._limit ? parseInt(liveBox._limit.value, 10) || 1000 : 1000;
        const started = Date.now();
        try {
          const r = await apiPost('/api/classes/loaded', { prefix: prefix, limit: limit });
          st.live = r;
          st.liveElapsed = Date.now() - started;
        } catch (err) {
          st.liveError = err;
        }
        st.liveLoading = false;
        if (!view.isConnected) return;
        drawLive();
      }

      function drawLive() {
        clearEl(liveBox);
        if (st.liveLoading) { liveBox.appendChild(loadingEl('Enumerating loaded classes in the target process (several seconds)')); return; }
        if (st.liveError) { liveBox.appendChild(errorEl(st.liveError, runLoaded)); return; }
        if (!st.live) {
          liveBox.appendChild(emptyEl('No scan yet', 'Enumerating loaded classes pauses the target for several seconds. This is marked experimental.'));
          return;
        }
        liveBox.appendChild(h('div', { class: 'row', style: { marginBottom: '8px' } },
          badge(st.live.count + ' matched', 'info'),
          badge('scanned ' + fmtNum(st.live.scanned), ''),
          st.live.truncated ? badge('truncated at limit', 'warn') : null,
          badge('experimental', 'warn'),
          h('span', { class: 'muted small', text: 'prefix "' + st.live.prefix + '" | round trip ' + fmtSeconds((st.liveElapsed || 0) / 1000) })));
        if (!st.live.loaded.length) { liveBox.appendChild(emptyEl('No loaded classes with that prefix')); return; }
        liveBox.appendChild(tableEl([
          { key: 'name', label: 'Loaded class', className: 'mono break' },
          { key: 'name', label: '', render: function (r) {
              const b = h('button', { class: 'btn small', type: 'button', onclick: function () { inspectLive(r.name); } }, 'Inspect live');
              return b;
            } },
        ], st.live.loaded.map(function (n) { return { name: n }; }), { maxHeight: '300px' }));
      }

      /* toolbar */
      searchInput = h('input', { type: 'search', placeholder: 'Class name or package token', value: st.query, 'aria-label': 'Class search query' });
      searchInput.addEventListener('keydown', function (ev) { if (ev.key === 'Enter') { st.query = searchInput.value.trim(); runSearch(); } });
      const limitInput = h('input', { type: 'number', min: '1', max: '500', value: String(st.limit), style: { width: '80px' }, 'aria-label': 'Result limit' });
      const searchBtn = h('button', { class: 'btn small primary', type: 'button', onclick: function () { st.query = searchInput.value.trim(); st.limit = parseInt(limitInput.value, 10) || 80; runSearch(); } }, 'Search');
      const buildBtn = h('button', {
        class: 'btn small', type: 'button',
        onclick: function () {
          busy(buildBtn, async function () {
            try {
              const r = await apiPost('/api/dex/build', {});
              toast('Indexed ' + fmtNum(r.summary.class_count) + ' classes', 'ok');
              await loadIndex();
              await runSearch();
            } catch (err) { failToast(err, 'discovery.dex'); }
          });
        },
      }, 'Build index');
      indexBox = h('div', { class: 'panel-body' });
      const toolbar = h('div', { class: 'toolbar' },
        fieldEl('Query', searchInput),
        fieldEl('Limit', limitInput, null, 'tiny'),
        searchBtn, buildBtn);
      const searchPanel = panelEl({ title: 'Static classes', sub: 'From the base APK DEX files', flush: true },
        toolbar, indexBox, h('div', { class: 'panel-body', style: { padding: '0' } }, resultsBox = h('div')));

      inspectBox = h('div', { class: 'panel-body' });
      const inspectPanel = panelEl({ title: 'Class inspector', sub: 'DEX members and live overloads' }, inspectBox);

      const livePrefix = h('input', { type: 'text', value: 'com.whatsapp', 'aria-label': 'Loaded class prefix' });
      const liveLimit = h('input', { type: 'number', min: '1', max: '5000', value: '1000', style: { width: '90px' }, 'aria-label': 'Loaded class limit' });
      const liveBtn = h('button', { class: 'btn small', type: 'button', onclick: function () { runLoaded(); } }, 'Scan loaded classes');
      const livePanel = panelEl({ title: 'Loaded classes', sub: 'Live enumeration, experimental' },
        issueNote('Enumerating loaded classes calls Java.enumerateLoadedClasses in the target and pauses it briefly (about 7 to 8 seconds for prefix com.whatsapp on the reference build).', 'info'),
        h('div', { class: 'form-inline', style: { marginBottom: '10px' } },
          fieldEl('Prefix', livePrefix), fieldEl('Limit', liveLimit), liveBtn),
        liveBox = h('div'));
      liveBox._prefix = livePrefix;
      liveBox._limit = liveLimit;

      view.appendChild(searchPanel);
      view.appendChild(inspectPanel);
      view.appendChild(livePanel);

      await loadIndex();
      if (st.index) await runSearch();
      else drawResults();

      if (App.state.pendingClass) {
        const name = App.state.pendingClass;
        App.state.pendingClass = null;
        searchInput.value = name;
        st.query = name;
        await runSearch();
        await runInspect(name);
      }
    },
  };

  /* ====================================================================== */
  /* Hooks                                                                  */
  /* ====================================================================== */

  V.hooks = {
    title: 'Hooks',
    subtitle: 'Install, observe and remove Java method hooks',
    group: 'Inspect',
    async render(view) {
      clearEl(view);
      const st = {
        hooks: [],
        status: null,
        events: [],
        eventsTotal: 0,
        eventsError: null,
        filterHook: '',
        selectedEvent: null,
        history: null,
        historyHook: null,
        autoRefresh: false,
        attached: true,
      };
      const hooksPanelHost = h('div');
      const streamHost = h('div');
      const historyHost = h('div');
      const detailHost = h('div');

      const className = h('input', { type: 'text', value: 'android.os.Bundle', spellcheck: 'false', placeholder: 'android.os.Bundle', 'aria-label': 'Class name' });
      const methodName = h('input', { type: 'text', value: 'putString', spellcheck: 'false', placeholder: 'putString', 'aria-label': 'Method name' });
      const mode = h('select', { 'aria-label': 'Hook mode' },
        h('option', { value: 'observe' }, 'observe (call original, record)'),
        h('option', { value: 'skip' }, 'skip (behavior-changing: return default value)'),
        h('option', { value: 'crash' }, 'crash (behavior-changing: throw in target)'));
      const argTypes = h('input', { type: 'text', spellcheck: 'false', placeholder: 'java.lang.String,java.lang.String', 'aria-label': 'Argument types' });
      const returnType = h('input', { type: 'text', spellcheck: 'false', placeholder: 'void', 'aria-label': 'Return type' });
      const maxHits = h('input', { type: 'number', min: '0', max: '500', value: '50', 'aria-label': 'Max hits' });
      const crashMessage = h('input', { type: 'text', placeholder: 'optional crash message', 'aria-label': 'Crash message' });
      const captureStack = h('input', { type: 'checkbox' });
      const javaStack = h('input', { type: 'checkbox' });
      const captureThis = h('input', { type: 'checkbox' });
      const captureArgs = h('input', { type: 'checkbox' });
      const formError = h('div', { class: 'form-error', role: 'alert' });
      const installBtn = h('button', {
        class: 'btn primary', type: 'button',
        onclick: function () {
          clearEl(formError);
          const payload = {
            className: className.value.trim(),
            methodName: methodName.value.trim(),
            mode: mode.value,
            confirmCrash: mode.value === 'crash',
            captureStack: captureStack.checked,
            javaStack: javaStack.checked,
            captureThis: captureThis.checked,
            captureArgs: captureArgs.checked,
            maxHits: parseInt(maxHits.value, 10),
          };
          if (!(maxHits.value !== '' && Number.isFinite(payload.maxHits))) delete payload.maxHits;
          const args = argTypes.value.split(',').map(function (s) { return s.trim(); }).filter(Boolean);
          if (args.length) payload.argumentTypes = args;
          if (returnType.value.trim()) payload.returnType = returnType.value.trim();
          if (mode.value === 'crash' && crashMessage.value.trim()) payload.crashMessage = crashMessage.value.trim();
          const runInstall = function () { busy(installBtn, async function () {
            try {
              const r = await apiPost('/api/hooks/add', payload);
              toast('Hook #' + r.hook.id + ' installed: ' + r.hook.signature, 'ok');
              await refresh();
            } catch (err) {
              formError.textContent = errMessage(err);
              failToast(err, 'hooks.add');
            }
          }); };
          if (mode.value === 'crash') {
            const target = App.state.runtimeTarget || 'selected WhatsApp process';
            const signature = payload.methodName + '(' + (payload.argumentTypes || []).join(', ') + ')' + (payload.returnType || 'any return type');
            if (!window.confirm('CRASH HOOK: this changes behavior and can terminate ' + target + '.\nTarget PID: ' + (App.state.runtimePid || 'unknown') + '\nMethod: ' + payload.className + '.' + signature + '\nRisk: behavior-changing; intentional exception in target process. Install?')) return;
          }
          runInstall();
        },
      }, 'Install hook');

      const formPanel = panelEl({
        title: 'Install hook',
        sub: 'observe forwards calls; skip changes behavior; crash intentionally throws in the target and requires confirmation. Strings/objects are redacted unless argument capture is enabled.',
      },
        h('div', { class: 'form-grid' },
          fieldEl('Class name', className, 'Fully qualified, for example android.os.Bundle'),
          fieldEl('Method name', methodName),
          fieldEl('Mode', mode),
          fieldEl('Max captured events', maxHits),
          fieldEl('Argument types', argTypes, 'Comma separated. Leave empty if the overload is unambiguous.'),
          fieldEl('Return type', returnType, 'Optional filter for overload resolution.'),
          fieldEl('Crash message', crashMessage, 'Used only in crash mode.'),
          h('div', { class: 'checks wide' },
            h('label', { class: 'check' }, captureStack, 'capture JS stack'),
            h('label', { class: 'check' }, javaStack, 'capture Java stack'),
            h('label', { class: 'check' }, captureThis, 'capture this'),
            h('label', { class: 'check' }, captureArgs, 'capture arguments'))),
        h('div', { class: 'row', style: { marginTop: '10px' } }, installBtn),
        formError);

      let timer = null;
      function applyAutoRefresh() {
        if (timer) { clearInterval(timer); timer = null; }
        if (st.autoRefresh) timer = setInterval(function () { loadEvents(true); }, 2000);
        App.stopPoll = function () { if (timer) { clearInterval(timer); timer = null; } };
      }

      function drawDetail() {
        clearEl(detailHost);
        detailHost.style.display = st.selectedEvent ? '' : 'none';
        if (!st.selectedEvent) return;
        detailHost.appendChild(panelEl({ title: 'Selected hook event', sub: 'seq ' + (st.selectedEvent.seq || 'n/a') + ' | hook #' + st.selectedEvent.hookId,
          actions: h('button', { class: 'btn small ghost', type: 'button', onclick: function () { st.selectedEvent = null; drawDetail(); } }, 'Close') },
          dataView(st.selectedEvent, { depth: 2 })));
      }

      function drawHooks() {
        clearEl(hooksPanelHost);
        const rows = st.hooks || [];
        const clearBtn = h('button', {
          class: 'btn small danger', type: 'button', disabled: !rows.length,
          onclick: function () {
            busy(clearBtn, async function () {
              try {
                const r = await apiPost('/api/hooks/clear', {});
                toast('Removed ' + r.removed + ' hooks', 'ok');
                await refresh();
              } catch (err) { failToast(err, 'hooks.clear'); }
            });
          },
        }, 'Clear all');
        const refreshBtn = h('button', { class: 'btn small', type: 'button', onclick: function () { refresh(); } }, 'Refresh');
        const headActions = [refreshBtn, clearBtn];
        const panel = panelEl({
          title: 'Active hooks',
          sub: st.status ? (st.status.activeHooks + ' active | ' + st.status.historySize + ' history records | ' + st.status.captures + ' captures') : '',
          actions: headActions,
          flush: true,
        });
        if (!rows.length) {
          panel.appendChild(emptyEl('No hooks installed', 'Install one above. Observe mode forwards to the original method; skip returns a default value; crash throws inside the hook.'));
        } else {
          panel.appendChild(tableEl([
            { key: 'id', label: 'ID', numeric: true, className: 'tight' },
            { key: 'signature', label: 'Signature', className: 'mono break' },
            { key: 'mode', label: 'Mode', render: function (r) { return badge(r.mode, r.mode === 'observe' ? 'info' : (r.mode === 'skip' ? 'warn' : 'bad')); } },
            { key: 'calls', label: 'Calls', numeric: true },
            { key: 'events', label: 'Events / max', numeric: true, render: function (r) { return r.events + ' / ' + r.maxHits; } },
            { key: 'active', label: 'State', render: function (r) { return r.active ? badge('active', 'ok') : badge('inactive', ''); } },
            { key: 'id', label: 'Actions', render: function (r) {
                const evBtn = h('button', { class: 'btn small', type: 'button', onclick: function () { st.filterHook = String(r.id); drawStream(); loadEvents(); } }, 'Events');
                const hisBtn = h('button', { class: 'btn small', type: 'button', onclick: function () { loadHistory(r.id); } }, 'History');
                const rmBtn = h('button', { class: 'btn small danger', type: 'button', onclick: function () {
                  busy(rmBtn, async function () {
                    try {
                      await apiPost('/api/hooks/remove', { hookId: r.id });
                      toast('Hook #' + r.id + ' removed', 'ok');
                      if (st.historyHook === r.id) { st.history = null; st.historyHook = null; drawHistory(); }
                      await refresh();
                    } catch (err) { failToast(err, 'hooks.remove'); }
                  });
                } }, 'Remove');
                return h('div', { class: 'btn-row' }, evBtn, hisBtn, rmBtn);
              } },
          ], rows));
        }
        hooksPanelHost.appendChild(panel);
      }

      function drawStream() {
        clearEl(streamHost);
        const filterSelect = h('select', { 'aria-label': 'Filter events by hook' },
          h('option', { value: '', selected: !st.filterHook }, 'All hooks'),
          (st.hooks || []).map(function (hk) {
            return h('option', { value: String(hk.id), selected: st.filterHook === String(hk.id) }, '#' + hk.id + ' ' + shortText(hk.signature, 44));
          }));
        filterSelect.addEventListener('change', function () { st.filterHook = filterSelect.value; st.selectedEvent = null; drawDetail(); loadEvents(); });
        const autoBtn = h('button', {
          class: 'btn small' + (st.autoRefresh ? ' active' : ''), type: 'button', 'aria-pressed': st.autoRefresh ? 'true' : 'false',
          onclick: function () { st.autoRefresh = !st.autoRefresh; applyAutoRefresh(); drawStream(); },
        }, st.autoRefresh ? 'Auto-refresh on' : 'Auto-refresh off');
        const refreshBtn = h('button', { class: 'btn small', type: 'button', onclick: function () { loadEvents(); } }, 'Refresh');
        const panel = panelEl({
          title: 'Hook events',
          sub: st.eventsError ? 'error loading events' : ('showing ' + st.events.length + ' of ' + st.eventsTotal + ' buffered'),
          actions: [filterSelect, autoBtn, refreshBtn],
          flush: true,
        });
        if (st.eventsError) {
          panel.appendChild(errorEl(st.eventsError, function () { loadEvents(); }));
        } else if (!st.events.length) {
          panel.appendChild(emptyEl('No hook events yet', 'Trigger the hooked method in WhatsApp, then press Refresh. Events are kept in a bounded buffer of 800 in the agent.'));
        } else {
          panel.appendChild(tableEl([
            { key: 'seq', label: 'Seq', numeric: true, className: 'tight' },
            { key: 'time', label: 'Time', render: function (r) { return fmtMs(r.time); }, className: 'tight' },
            { key: 'hookId', label: 'Hook', numeric: true, className: 'tight' },
            { key: 'signature', label: 'Signature', className: 'mono', render: function (r) { return h('span', { class: 'mono', text: shortText(r.signature, 46) }); } },
            { key: 'args', label: 'Args', render: function (r) { return h('span', { class: 'mono small', text: shortText(JSON.stringify(r.args === undefined ? [] : r.args), 64) }); } },
            { key: 'outcome', label: 'Outcome', render: function (r) {
                if (r.error !== undefined) return badge('error', 'bad');
                return badge('returned', 'ok');
              } },
            { key: 'out', label: 'Result / error', render: function (r) {
                return h('span', { class: 'mono small', text: shortText(r.error !== undefined ? r.error : JSON.stringify(r.result), 72) });
              } },
          ], st.events.slice().reverse(), {
            rowKey: function (r) { return r.seq; },
            selectedKey: st.selectedEvent ? st.selectedEvent.seq : undefined,
            onRowClick: function (r) { st.selectedEvent = r; drawStream(); drawDetail(); },
            maxHeight: '360px',
          }));
        }
        streamHost.appendChild(panel);
      }

      function drawHistory() {
        clearEl(historyHost);
        historyHost.style.display = st.history ? '' : 'none';
        if (!st.history) return;
        const events = st.history.events || [];
        historyHost.appendChild(panelEl({
          title: 'Hook history' + (st.historyHook ? ' for #' + st.historyHook : ''),
          sub: events.length + ' of ' + st.history.total + ' records',
          flush: true,
          actions: h('button', { class: 'btn small ghost', type: 'button', onclick: function () { st.history = null; st.historyHook = null; drawHistory(); } }, 'Close'),
        },
          events.length
            ? tableEl([
                { key: 'seq', label: 'Seq', numeric: true, className: 'tight' },
                { key: 'time', label: 'Time', render: function (r) { return fmtMs(r.time); }, className: 'tight' },
                { key: 'hookId', label: 'Hook', numeric: true, className: 'tight' },
                { key: 'signature', label: 'Signature', render: function (r) { return h('span', { class: 'mono', text: shortText(r.signature, 46) }); } },
                { key: 'error', label: 'Error', render: function (r) { return r.error !== undefined ? h('span', { class: 'break', text: shortText(r.error, 80) }) : ''; } },
              ], events.slice().reverse(), {
                rowKey: function (r) { return r.seq; },
                selectedKey: st.selectedEvent ? st.selectedEvent.seq : undefined,
                onRowClick: function (r) { st.selectedEvent = r; drawDetail(); },
                maxHeight: '300px',
              })
            : emptyEl('No history records for this hook yet')));
      }

      async function refresh() {
        let status;
        let hooks;
        try {
          const res = await Promise.all([apiGet('/api/hooks/list'), apiGet('/api/hooks/status')]);
          hooks = res[0];
          status = res[1];
          st.attached = true;
        } catch (err) {
          if (err.code === 'not_attached') {
            st.attached = false;
            clearEl(hooksPanelHost);
            const openBtn = h('button', { class: 'btn small primary', type: 'button', onclick: function () { location.hash = '#/runtime'; } }, 'Open Runtime');
            hooksPanelHost.appendChild(panelEl({ title: 'Active hooks' },
              emptyEl('Runtime is not attached', 'Attach to the WhatsApp process before installing or listing hooks.', openBtn)));
            clearEl(streamHost);
            clearEl(historyHost);
            clearEl(detailHost);
            return;
          }
          clearEl(hooksPanelHost);
          hooksPanelHost.appendChild(panelEl({ title: 'Active hooks' }, errorEl(err, refresh)));
          return;
        }
        st.hooks = hooks.hooks || [];
        st.status = status;
        drawHooks();
        drawStream();
        if (st.historyHook) {
          const hk = st.hooks.find(function (x) { return x.id === st.historyHook; });
          if (!hk) { st.history = null; st.historyHook = null; drawHistory(); }
        }
        await loadEvents();
      }

      async function loadEvents(silent) {
        if (!st.attached) return;
        try {
          const params = { limit: 80 };
          if (st.filterHook) params.hookId = st.filterHook;
          const r = await apiGet('/api/hooks/events', params);
          st.events = r.events || [];
          st.eventsTotal = r.total || 0;
          st.eventsError = null;
        } catch (err) {
          st.eventsError = err;
          if (!silent) failToast(err, 'hooks.events');
        }
        if (!view.isConnected) return;
        if (st.selectedEvent) {
          const found = st.events.find(function (e) { return e.seq === st.selectedEvent.seq; });
          if (found) st.selectedEvent = found;
        }
        drawStream();
        drawDetail();
      }

      async function loadHistory(hookId) {
        try {
          const r = await apiGet('/api/hooks/history', { hookId: hookId, limit: 80 });
          st.history = r;
          st.historyHook = String(hookId);
          drawHistory();
        } catch (err) {
          failToast(err, 'hooks.history');
        }
      }

      view.appendChild(formPanel);
      view.appendChild(hooksPanelHost);
      view.appendChild(detailHost);
      view.appendChild(historyHost);
      view.appendChild(streamHost);
      App.stopPoll = function () { if (timer) { clearInterval(timer); timer = null; } };
      await refresh();
    },
  };

  /* ====================================================================== */
  /* Objects                                                                */
  /* ====================================================================== */

  V.objects = {
    title: 'Objects',
    subtitle: 'Captured object references and gated field inspection',
    group: 'Inspect',
    async render(view) {
      clearEl(view);
      const st = { captures: [], selected: null, inspect: null, inspectError: null, listError: null, attached: true };
      const listHost = h('div');
      const detailHost = h('div');

      function drawDetail() {
        clearEl(detailHost);
        if (st.inspectError) { detailHost.appendChild(panelEl({ title: 'Object field inspection' }, errorEl(st.inspectError))); return; }
        if (!st.inspect) { clearEl(detailHost); return; }
        const rows = (st.inspect.fields || []).map(function (f) {
          return { name: f.name, value: typeof f.value === 'object' && f.value !== null ? JSON.stringify(f.value) : String(f.value) };
        });
        detailHost.appendChild(panelEl({
          title: 'Captured object #' + st.inspect.id,
          sub: st.inspect.className + ' | ' + st.inspect.totalFields + ' readable fields' + (st.inspect.experimental ? ' | experimental' : ''),
        },
          rows.length
            ? tableEl([
                { key: 'name', label: 'Field', className: 'mono' },
                { key: 'value', label: 'Value', className: 'mono break' },
              ], rows)
            : emptyEl('No fields read'),
          (st.inspect.skipped || []).length
            ? h('details', { style: { marginTop: '8px' } },
                h('summary', { class: 'small muted', text: 'Skipped fields (' + st.inspect.skipped.length + ')' }),
                dataView(st.inspect.skipped, { depth: 1 }))
            : null,
          h('div', { style: { marginTop: '10px' } }, dataView(st.inspect, { depth: 1 }))));
      }

      function drawList() {
        clearEl(listHost);
        if (st.listError) {
          if (st.listError.code === 'not_attached') {
            const openBtn = h('button', { class: 'btn small primary', type: 'button', onclick: function () { location.hash = '#/runtime'; } }, 'Open Runtime');
            listHost.appendChild(panelEl({ title: 'Captured objects' },
              emptyEl('Runtime is not attached', 'Captured references come from hook hits with captureThis or captureArgs enabled. Attach first.', openBtn)));
          } else {
            listHost.appendChild(panelEl({ title: 'Captured objects' }, errorEl(st.listError, load)));
          }
          return;
        }
        const refreshBtn = h('button', { class: 'btn small', type: 'button', onclick: function () { load(); } }, 'Refresh');
        const clearBtn = h('button', {
          class: 'btn small danger', type: 'button', disabled: !st.captures.length,
          onclick: function () {
            busy(clearBtn, async function () {
              try {
                const r = await apiPost('/api/objects/clear', {});
                toast('Cleared ' + (r.cleared || 0) + ' captures', 'ok');
                st.inspect = null; st.inspectError = null; st.selected = null;
                drawDetail();
                await load();
              } catch (err) { failToast(err, 'objects.clear'); }
            });
          },
        }, 'Clear captures');
        const panel = panelEl({ title: 'Captured objects', sub: st.captures.length + ' references in the agent capture table', actions: [refreshBtn, clearBtn], flush: true });
        if (!st.captures.length) {
          panel.appendChild(emptyEl('No captured objects', 'Install a hook with capture this or capture arguments, trigger it, then return here.'));
        } else {
          panel.appendChild(tableEl([
            { key: 'id', label: 'ID', numeric: true, className: 'tight' },
            { key: 'className', label: 'Class', className: 'mono break' },
            { key: 'hookId', label: 'Hook', numeric: true, className: 'tight' },
            { key: 'source', label: 'Source', render: function (r) { return badge(r.source + (r.index === null || r.index === undefined ? '' : ' ' + r.index), r.source === 'this' ? 'info' : ''); } },
            { key: 'time', label: 'Captured', render: function (r) { return fmtMs(r.time); }, className: 'tight' },
            { key: 'id', label: '', render: function (r) {
                const btn = h('button', { class: 'btn small', type: 'button', onclick: function () { inspect(r.id); } }, 'Inspect');
                return btn;
              } },
          ], st.captures, {
            rowKey: function (r) { return r.id; },
            selectedKey: st.selected,
          }));
        }
        listHost.appendChild(panel);
      }

      async function inspect(id) {
        st.selected = id;
        st.inspect = null;
        st.inspectError = null;
        try {
          st.inspect = await apiPost('/api/objects/inspect', { id: id, maxFields: 30 });
        } catch (err) {
          st.inspectError = err;
          failToast(err, 'objects.inspect');
        }
        if (!view.isConnected) return;
        drawList();
        drawDetail();
      }

      async function load() {
        st.listError = null;
        try {
          const r = await apiGet('/api/objects/list');
          st.captures = r.captures || [];
        } catch (err) {
          st.listError = err;
        }
        if (!view.isConnected) return;
        drawList();
      }

      view.appendChild(issueNote(
        'Object field inspection is gated behind the bootstrap flag IRISW_EXPERIMENTAL_OBJECT_FIELDS=1. Creating Frida bridge field wrappers calls java.lang.reflect.Field.getGenericType and SIGSEGVed the reference ART build, so the agent refuses objects.inspect unless that flag is set before attach.', ''));
      view.appendChild(listHost);
      view.appendChild(detailHost);
      await load();
    },
  };
})();
