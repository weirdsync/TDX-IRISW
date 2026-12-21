import { truncate } from '../utf8.js';

const PRIMITIVES = {
  void: undefined,
  boolean: false,
  byte: 0,
  short: 0,
  int: 0,
  long: 0,
  float: 0,
  double: 0,
  char: 0
};

function describeValue(value) {
  if (value === null || value === undefined) return value === null ? null : undefined;
  const kind = typeof value;
  if (kind === 'string') return truncate(value, 300);
  if (kind === 'number' || kind === 'boolean') return value;
  if (kind === 'bigint') return String(value);
  if (Array.isArray(value)) {
    const out = [];
    for (let i = 0; i < value.length && i < 12; i++) out.push(describeValue(value[i]));
    return { $array: out, length: value.length };
  }
  if (kind === 'object') {
    try {
      if (typeof value.$className === 'string') return { $className: value.$className };
      return { $type: Object.prototype.toString.call(value) };
    } catch (e) {
      return { $type: 'object' };
    }
  }
  return { $type: kind };
}

function defaultValueFor(returnType) {
  if (Object.prototype.hasOwnProperty.call(PRIMITIVES, returnType)) {
    return PRIMITIVES[returnType];
  }
  return null;
}

function jsStack(limit) {
  const err = new Error();
  const lines = String(err.stack || '').split('\n');
  return lines.slice(1, 1 + limit).join('\n').slice(0, 2000);
}

export function createHookHandlers(ctx) {
  const hooks = new Map();
  const history = [];
  const MAX_HISTORY = 400;
  let nextId = 1;
  let eventSeq = 0;

  // Build a real Java RuntimeException so a crash hook raises inside the
  // calling Java thread instead of only failing the agent script next tick.
  function javaFailure(message) {
    try {
      const RuntimeException = ctx.Java.use('java.lang.RuntimeException');
      return RuntimeException.$new(String(message));
    } catch (e) {
      return new Error(message);
    }
  }

  function typesOf(overload) {
    const out = [];
    const argTypes = overload.argumentTypes || [];
    for (let i = 0; i < argTypes.length; i++) {
      const t = argTypes[i];
      out.push(String(t && (t.className || t.name) ? (t.className || t.name) : t));
    }
    return out;
  }

  function retTypeOf(overload) {
    const t = overload.returnType;
    return String(t && (t.className || t.name) ? (t.className || t.name) : t);
  }

  function restore(record) {
    try {
      if (record.overload) record.overload.implementation = null;
    } catch (e) {}
    record.active = false;
  }

  function describeOverloads(overloads) {
    return overloads.map(function (ov) {
      return ov.methodName + '(' + typesOf(ov).join(',') + ')' + retTypeOf(ov);
    });
  }

  function javaStack(limit) {
    try {
      return ctx.withJava(function () {
        const Log = ctx.Java.use('android.util.Log');
        const Throwable = ctx.Java.use('java.lang.Throwable');
        return String(Log.getStackTraceString(Throwable.$new())).split('\n').slice(0, limit).join('\n').slice(0, 2000);
      });
    } catch (e) {
      return null;
    }
  }

  function keepHistory(record) {
    history.push(record);
    if (history.length > MAX_HISTORY) history.splice(0, history.length - MAX_HISTORY);
  }

  function cleanupAll() {
    for (const record of hooks.values()) restore(record);
    hooks.clear();
    clearAllCaptures();
  }

  function clearAllCaptures() {
    ctx.captures.clear();
    ctx.nextCaptureId = 1;
  }

  ctx.onShutdown(cleanupAll);

  return {
    'hooks.add': function (params) {
      const className = String((params && params.className) || '').trim();
      const methodName = String((params && params.methodName) || '').trim();
      if (!className || !methodName) throw new Error('className and methodName are required');
      if (methodName === '<init>' || methodName === '<clinit>' || methodName.indexOf('$') === 0) {
        throw new Error('constructors and $-prefixed bridge helpers cannot be hooked');
      }
      const mode = String((params && params.mode) || 'observe');
      if (mode !== 'observe' && mode !== 'skip' && mode !== 'crash') {
        throw new Error('mode must be observe, skip or crash');
      }

      const created = ctx.withJava(function () {
        const wrapper = ctx.Java.use(className);
        const dispatcher = wrapper[methodName];
        if (typeof dispatcher !== 'function' || !Array.isArray(dispatcher.overloads)) {
          throw new Error('method not found on wrapper: ' + className + '.' + methodName);
        }
        const wantedArgs = Array.isArray(params.argumentTypes) ? params.argumentTypes.map(String) : null;
        const wantedReturn = params.returnType ? String(params.returnType) : null;
        const all = dispatcher.overloads;
        const matches = [];
        for (let i = 0; i < all.length; i++) {
          const ov = all[i];
          const args = typesOf(ov);
          if (wantedArgs) {
            if (args.length !== wantedArgs.length) continue;
            let same = true;
            for (let j = 0; j < args.length; j++) {
              if (args[j] !== wantedArgs[j]) { same = false; break; }
            }
            if (!same) continue;
          }
          if (wantedReturn && retTypeOf(ov) !== wantedReturn) continue;
          matches.push(ov);
        }
        if (matches.length === 0) {
          throw new Error('no overload matches; available: ' + describeOverloads(all).join(' | '));
        }
        if (matches.length > 1) {
          throw new Error('overload is ambiguous; specify argumentTypes from: ' + describeOverloads(matches).join(' | '));
        }

        const overload = matches[0];
        const argTypes = typesOf(overload);
        const returnType = retTypeOf(overload);
        const id = nextId++;
        const record = {
          id: id,
          className: className,
          methodName: methodName,
          argumentTypes: argTypes,
          returnType: returnType,
          signature: methodName + '(' + argTypes.join(',') + ')' + returnType,
          mode: mode,
          crashMessage: params.crashMessage ? String(params.crashMessage).slice(0, 200) : null,
          captureStack: !!params.captureStack,
          javaStack: !!params.javaStack,
          captureThis: !!params.captureThis,
          captureArgs: !!params.captureArgs,
          maxHits: Math.max(0, Math.min(500, Number(params.maxHits === undefined ? 50 : params.maxHits))),
          calls: 0,
          events: 0,
          createdAt: Date.now(),
          active: true,
          overload: overload,
          lastError: null
        };

        overload.implementation = function () {
          const self = this;
          const args = [];
          for (let i = 0; i < arguments.length; i++) args.push(arguments[i]);
          record.calls++;
          const emit = record.events < record.maxHits;
          let rec = null;
          if (emit) {
            rec = {
              hookId: record.id,
              signature: record.signature,
              seq: ++eventSeq,
              time: Date.now(),
              threadId: Process.getCurrentThreadId()
            };
            try { rec.args = args.map(function (value) {
              if (typeof value === 'string') return { type: 'java.lang.String', length: value.length, redacted: true };
              if (value === null || value === undefined || typeof value === 'number' || typeof value === 'boolean') return value;
              return { $className: value.$className || 'object', redacted: true };
            }); } catch (e) { rec.args = []; }
            if (record.captureArgs) {
              rec.args = args.map(describeValue);
              rec.argsCaptured = true;
            }
            if (record.captureStack) rec.stack = jsStack(4);
            if (record.javaStack) rec.javaStack = javaStack(8);
            if (record.captureThis || record.captureArgs) {
          const refs = [];
          if (record.captureThis) {
                const ref = ctx.capture(self, { hookId: record.id, source: 'this' });
                if (ref) rec.thisRef = ref;
              }
              if (record.captureArgs) {
                for (let i = 0; i < args.length; i++) {
                  const ref = ctx.capture(args[i], { hookId: record.id, source: 'arg', index: i });
                  if (ref) refs.push({ index: i, ref: ref });
                }
                if (refs.length) rec.argRefs = refs;
              }
            }
            if (record.mode === 'crash') {
              rec.risk = 'behavior-changing';
              rec.warning = 'This hook intentionally throws inside the target process.';
            }
          }

          const finish = function (result, error) {
            if (rec) {
              if (error !== undefined) rec.error = truncate(error, 300);
              else rec.result = describeValue(result);
              rec.durationMs = Math.max(0, Date.now() - rec.time);
              record.events++;
              keepHistory(rec);
              ctx.emit('hook.hit', rec);
            }
          };

          if (record.mode === 'skip') {
            const value = defaultValueFor(record.returnType);
            finish(value, undefined);
            return value;
          }

          if (record.mode === 'crash') {
            const message = record.crashMessage || ('IRISW injected failure in ' + record.signature);
            finish(undefined, message);
            throw javaFailure(message);
          }

          let result;
          try {
            result = self[methodName].apply(self, args);
          } catch (e) {
            const message = String(e && e.message ? e.message : e);
            record.lastError = message.slice(0, 300);
            finish(undefined, message);
            throw e;
          }
          finish(result, undefined);
          return result;
        };

        hooks.set(id, record);
        return {
          id: id,
          className: className,
          methodName: methodName,
          argumentTypes: argTypes,
          returnType: returnType,
          signature: record.signature,
          mode: mode,
          captureStack: record.captureStack,
          javaStack: record.javaStack,
          captureThis: record.captureThis,
          captureArgs: record.captureArgs,
          maxHits: record.maxHits,
          createdAt: record.createdAt,
          active: true
        };
      });

      return { hook: created };
    },

    'hooks.list': function () {
      const out = [];
      for (const record of hooks.values()) {
        out.push({
          id: record.id,
          className: record.className,
          methodName: record.methodName,
          argumentTypes: record.argumentTypes,
          returnType: record.returnType,
          signature: record.signature,
          mode: record.mode,
          captureStack: record.captureStack,
          javaStack: record.javaStack,
          captureThis: record.captureThis,
          captureArgs: record.captureArgs,
          maxHits: record.maxHits,
          calls: record.calls,
          events: record.events,
          createdAt: record.createdAt,
          active: record.active,
          lastError: record.lastError
        });
      }
      return { hooks: out };
    },

    'hooks.remove': function (params) {
      const id = Number(params && params.id);
      const record = hooks.get(id);
      if (!record) throw new Error('no such hook: ' + String(params && params.id));
      restore(record);
      hooks.delete(id);
      return { removed: true, id: id };
    },

    'hooks.clear': function () {
      const ids = Array.from(hooks.keys());
      cleanupAll();
      return { removed: ids.length, ids: ids };
    },

    'hooks.history': function (params) {
      const hookId = params && params.hookId !== undefined ? Number(params.hookId) : null;
      const limit = Math.max(1, Math.min(MAX_HISTORY, Number((params && params.limit) || 100)));
      let items = history;
      if (hookId !== null) items = items.filter(function (r) { return r.hookId === hookId; });
      return { events: items.slice(-limit), total: items.length };
    },

    'hooks.status': function () {
      return {
        activeHooks: hooks.size,
        historySize: history.length,
        captures: ctx.captures.size,
        nextId: nextId
      };
    },

    // Internal helpers reused by the objects handler.
    _restoreAll: cleanupAll
  };
}
