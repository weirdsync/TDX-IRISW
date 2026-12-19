import Java from 'frida-java-bridge';

import { createContext } from './context.js';
import { startTransport } from './rpc.js';
import { createRuntimeHandlers } from './handlers/runtime.js';
import { createClassHandlers } from './handlers/classes.js';
import { createHookHandlers } from './handlers/hooks.js';
import { createObjectHandlers } from './handlers/objects.js';

const cfg = globalThis.__IRISW_CFG__;
if (!cfg || !cfg.host || !cfg.port || !cfg.token) {
  throw new Error('IRISW bootstrap configuration is missing');
}

const startedAt = Date.now();
let transport = null;

const ctx = createContext({
  Java,
  emit(name, data) {
    if (transport) transport.emit(name, data);
  }
});
ctx.experimentalObjectFields = !!cfg.experimentalObjectFields;

const handlers = Object.assign(
  {},
  createRuntimeHandlers(ctx, { startedAt }),
  createClassHandlers(ctx),
  createHookHandlers(ctx),
  createObjectHandlers(ctx)
);

handlers['runtime.shutdown'] = function () {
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
