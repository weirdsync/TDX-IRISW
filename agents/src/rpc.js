// Loopback JSON-lines transport between the injected agent and the host backend.

import { utf8Encode, utf8Decode } from './utf8.js';

export async function startTransport(cfg, handlers) {
  const conn = await Socket.connect({ family: 'ipv4', host: cfg.host, port: cfg.port });
  const input = conn.input;
  const output = conn.output;

  let writeChain = Promise.resolve();
  let closed = false;
  let pending = new Uint8Array(0);

  function writeLine(line) {
    const bytes = utf8Encode(line + '\n');
    const run = () => output.writeAll(bytes);
    writeChain = writeChain.then(run, run);
    return writeChain;
  }

  function sendRaw(obj) {
    if (closed) return Promise.resolve();
    let line;
    try {
      line = JSON.stringify(obj);
    } catch (e) {
      return Promise.resolve();
    }
    return writeLine(line).catch(function () {});
  }

  const transport = {
    emit(name, data) {
      return sendRaw({ event: name, data: data === undefined ? null : data });
    },
    close() {
      if (closed) return;
      closed = true;
      clearInterval(keepAlive);
      try { output.close(); } catch (e) {}
      try { input.close(); } catch (e) {}
      try { conn.close(); } catch (e) {}
      try { handlers._onClose && handlers._onClose(); } catch (e) {}
    }
  };

  // The keepalive timer keeps frida-inject's script runtime alive while the
  // socket is open. It is cleared on close().
  const keepAlive = setInterval(function () {}, 1000);

  await sendRaw({ hello: { token: cfg.token, pid: Process.id, arch: Process.arch } });

  function respond(id, ok, value) {
    if (ok) {
      sendRaw({ id: id, ok: true, result: value === undefined ? null : value });
    } else {
      const error = value && value.message ? value : new Error(String(value));
      sendRaw({
        id: id,
        ok: false,
        error: { message: String(error.message || error), stack: error.stack ? String(error.stack).slice(0, 1200) : null }
      });
    }
  }

  function dispatch(line) {
    let msg;
    try {
      msg = JSON.parse(line);
    } catch (e) {
      return;
    }
    if (msg === null || typeof msg !== 'object' || msg.method === undefined) return;
    const id = msg.id;
    const handler = handlers[msg.method];
    if (typeof handler !== 'function') {
      respond(id, false, new Error('unknown agent method: ' + msg.method));
      return;
    }
    let result;
    try {
      result = handler(msg.params || {});
    } catch (e) {
      respond(id, false, e);
      return;
    }
    if (result && typeof result.then === 'function') {
      result.then(function (value) { respond(id, true, value); }, function (e) { respond(id, false, e); });
    } else {
      respond(id, true, result);
    }
  }

  function takeLines() {
    const lines = [];
    let index;
    while ((index = pending.indexOf(10)) !== -1) {
      const lineBytes = pending.slice(0, index);
      pending = pending.slice(index + 1);
      const line = utf8Decode(lineBytes);
      if (line.trim().length > 0) lines.push(line);
    }
    return lines;
  }

  async function readLoop() {
    try {
      while (!closed) {
        const chunk = await input.read(65536);
        if (!chunk || chunk.byteLength === 0) break;
        const bytes = new Uint8Array(chunk);
        const merged = new Uint8Array(pending.length + bytes.length);
        merged.set(pending, 0);
        merged.set(bytes, pending.length);
        pending = merged;
        const lines = takeLines();
        for (const line of lines) dispatch(line);
      }
    } catch (e) {
      // Socket error: treated as a disconnect.
    }
    if (!closed) {
      closed = true;
      clearInterval(keepAlive);
      try { conn.close(); } catch (e) {}
      try { handlers._onClose && handlers._onClose(); } catch (e) {}
    }
  }

  readLoop();
  return transport;
}
