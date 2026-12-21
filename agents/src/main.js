import Java from 'frida-java-bridge';

import { createContext } from './context.js';
import { startTransport } from './rpc.js';
import { createRuntimeHandlers } from './handlers/runtime.js';
import { createClassHandlers } from './handlers/classes.js';
import { createHookHandlers } from './handlers/hooks.js';
import { createObjectHandlers } from './handlers/objects.js';
import { createInvokeHandlers } from './handlers/invoke.js';

const cfg = globalThis.__IRISW_CFG__;
if (!cfg || !cfg.host || !cfg.port || !cfg.token) {
  throw new Error('IRISW bootstrap configuration is missing');
}

const startedAt = Date.now();
let transport = null;
const configuredIdentity = Object.assign(
  { package: null, pid: Process.id, processName: Process.name },
  cfg.identity || {}
);

const ctx = createContext({
  Java,
  emit(name, data) {
    if (transport) transport.emit(name, data);
  }
});
ctx.targetIdentity = configuredIdentity;
ctx.experimentalObjectFields = !!cfg.experimentalObjectFields;

const handlers = Object.assign(
  {},
  createRuntimeHandlers(ctx, { startedAt }),
  createClassHandlers(ctx),
  createHookHandlers(ctx),
  createObjectHandlers(ctx),
  createInvokeHandlers(ctx)
);

const hookRuntime = handlers['hooks.add'];
handlers['hooks.add'] = function (params) {
  const mode = params && params.mode ? String(params.mode) : 'observe';
  if (mode === 'crash' && (!params || params.confirmCrash !== true)) {
    throw new Error('crash mode changes target behavior and may terminate the app; pass confirmCrash: true after reviewing the target and method');
  }
  const result = hookRuntime(params || {});
  const hook = result && result.hook ? result.hook : {};
  ctx.emit('runtime.hook', {
    action: 'add',
    risk: mode === 'observe' ? 'observational' : 'behavior-changing',
    className: hook.className || String(params.className || ''),
    methodName: hook.methodName || String(params.methodName || ''),
    signature: hook.signature || null,
    process: configuredIdentity.processName || null,
    pid: configuredIdentity.pid || Process.id,
    mode,
    hookId: hook.id || null,
    target: configuredIdentity
  });
  return result;
};

const hookRemove = handlers['hooks.remove'];
handlers['hooks.remove'] = function (params) {
  const id = Number(params && params.id);
  const result = hookRemove(params || {});
  ctx.emit('runtime.hook', { action: 'remove', risk: 'observational', hookId: id, target: configuredIdentity });
  return result;
};

handlers['runtime.shutdown'] = function () {
  try {
    const hooks = handlers['hooks.list']({}).hooks || [];
    ctx.emit('runtime.hook', {
      action: 'shutdown',
      risk: 'cleanup',
      activeHooks: hooks.map(function (hook) { return { id: hook.id, signature: hook.signature, mode: hook.mode }; }),
      target: configuredIdentity
    });
  } catch (e) {}
  setTimeout(function () {
    try {
      ctx.runCleanup();
    } catch (e) {}
    if (transport) transport.close();
  }, 80);
  return { closing: true };
};

handlers._onClose = function () {
  ctx.runCleanup();
};

startTransport(cfg, handlers).then(
  function (t) {
    transport = t;
  },
  function (e) {
    // Nothing to report to if the socket never opened; let the script end so
    // frida-inject exits and the host can surface its captured log.
    send({ error: 'transport: ' + String(e) });
  }
);

// Fallback keepalive until the transport's own keepalive takes over. Without
// an active timer or socket the script would finish and frida-inject would
// detach immediately.
const bootKeepAlive = setInterval(function () {
  if (transport) clearInterval(bootKeepAlive);
}, 200);
