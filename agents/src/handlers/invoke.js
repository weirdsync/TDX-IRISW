// Guarded Java invocation primitive. It exposes overload-checked constructor,
// static and instance calls plus bounded object handles, without reading
// fields (bridge field wrappers crash this ART build).

const MAX_REFS = 128;
const IDENTIFIER = /^[A-Za-z_$][A-Za-z0-9_$]*$/;
const PRIMITIVES = {
  boolean: true,
  byte: true,
  short: true,
  int: true,
  long: true,
  float: true,
  double: true,
  char: true
};
// Frida bridge method types (frida-java-bridge class-factory.js).
const CONSTRUCTOR_METHOD = 1;
const STATIC_METHOD = 2;
const INSTANCE_METHOD = 3;

function normalizeTypeName(type) {
  if (type === null || type === undefined) return '';
  let text = String(type).trim();
  if (!text) return '';
  if (text.charAt(0) === 'L' && text.charAt(text.length - 1) === ';') {
    text = text.slice(1, -1);
  }
  return text.replace(/\//g, '.');
}

function typeNameOf(type) {
  if (!type) return '?';
  return normalizeTypeName(type.className || type.name || type);
}

function overloadSignature(ov, methodName) {
  const argTypes = (ov.argumentTypes || []).map(typeNameOf);
  return (methodName || ov.methodName || '?') + '(' + argTypes.join(',') + ')' + typeNameOf(ov.returnType);
}

function describeOverloads(overloads, methodName) {
  if (!overloads || !overloads.length) return '(none)';
  return overloads.map(function (ov) { return overloadSignature(ov, methodName); }).join(' | ');
}

function normalizeKind(kind) {
  const text = String(kind || '').trim().toLowerCase();
  if (text === 'static') return 'static';
  if (text === 'instance') return 'instance';
  if (text === 'constructor' || text === 'new' || text === 'ctor') return 'constructor';
  return null;
}

function primitiveName(typeName) {
  return Object.prototype.hasOwnProperty.call(PRIMITIVES, typeName) ? typeName : null;
}

export function createInvokeHandlers(ctx) {
  const refs = new Map();
  let nextRef = 1;

  function clearRefs() {
    const count = refs.size;
    refs.clear();
    return count;
  }

  ctx.onShutdown(clearRefs);

  function addRef(obj) {
    const className = String((obj && obj.$className) || 'java.lang.Object');
    if (refs.size >= MAX_REFS) {
      const oldest = refs.keys().next().value;
      refs.delete(oldest);
    }
    const id = nextRef++;
    refs.set(id, { id: id, obj: obj, className: className, createdAt: Date.now() });
    return id;
  }

  function parseRefId(spec, label) {
    let raw = spec;
    if (spec !== null && typeof spec === 'object' && !Array.isArray(spec)) {
      if (Object.prototype.hasOwnProperty.call(spec, '$ref')) raw = spec.$ref;
      else if (Object.prototype.hasOwnProperty.call(spec, 'ref')) raw = spec.ref;
    }
    const id = Number(raw);
    if (!Number.isInteger(id) || id <= 0) {
      throw new Error(label + ' must be a positive handle id');
    }
    return id;
  }

  function resolveRef(spec, label) {
    const id = parseRefId(spec, label);
    const entry = refs.get(id);
    if (!entry) throw new Error(label + ' references unknown handle ' + id);
    return entry.obj;
  }

  function resolveCaptureId(spec) {
    let raw = spec;
    if (spec !== null && typeof spec === 'object' && Object.prototype.hasOwnProperty.call(spec, '$capture')) {
      raw = spec.$capture;
    }
    const id = Number(raw);
    if (!Number.isInteger(id) || id <= 0) throw new Error('$capture must be a positive capture id');
    const capture = ctx.captures.get(id);
    if (!capture) throw new Error('no captured object with id ' + id);
    return capture.obj;
  }

  function toJavaArg(spec, expectedType) {
    if (spec === null) {
      if (primitiveName(expectedType)) throw new Error('null is not valid for primitive ' + expectedType);
      return null;
    }
    if (typeof spec === 'string' || typeof spec === 'number' || typeof spec === 'boolean') {
      const primitive = primitiveName(expectedType);
      if (primitive === 'boolean' && typeof spec !== 'boolean') {
        throw new Error('expected boolean argument, got ' + typeof spec);
      }
      if (primitive && primitive !== 'boolean' && typeof spec !== 'number') {
        throw new Error('expected ' + primitive + ' argument, got ' + typeof spec);
      }
      return spec;
    }
    if (typeof spec === 'object' && !Array.isArray(spec)) {
      if (Object.prototype.hasOwnProperty.call(spec, '$ref')) {
        return resolveRef(spec, 'argument');
      }
      if (Object.prototype.hasOwnProperty.call(spec, '$capture')) {
        return resolveCaptureId(spec);
      }
    }
    throw new Error('argument must be a JSON primitive, null, {"$ref": id} or {"$capture": id}');
  }

  function describeResult(result) {
    if (result === null || result === undefined) {
      return { value: null, valueKind: result === undefined ? 'void' : 'null' };
    }
    const kind = typeof result;
    if (kind === 'string' || kind === 'number' || kind === 'boolean') {
      return { value: result, valueKind: kind };
    }
    if (kind === 'bigint') {
      return { value: String(result), valueKind: 'long' };
    }
    if (kind === 'object' && typeof result.$className === 'string') {
      const id = addRef(result);
      return { ref: id, valueKind: 'object', objectClass: String(result.$className) };
    }
    if (Array.isArray(result)) {
      return { value: { arrayLength: result.length }, valueKind: 'array' };
    }
    return { value: null, valueKind: kind };
  }

  return {
    'java.invoke': function (params) {
      params = params || {};
      const rawClassName = String(params.className || '').trim();
      if (!rawClassName) throw new Error('className is required');
      const className = normalizeTypeName(rawClassName);
      const kind = normalizeKind(params.kind || (params.method === '<init>' ? 'constructor' : ''));
      if (!kind) throw new Error('kind must be static, instance or constructor');

      let methodName;
      if (kind === 'constructor') {
        if (params.method && params.method !== '<init>' && params.method !== '$init' && params.method !== '$new') {
          throw new Error('constructor kind does not take a method name');
        }
        methodName = '$new';
      } else {
        methodName = String(params.method || '').trim();
        if (!IDENTIFIER.test(methodName)) throw new Error('method must be a valid Java identifier');
      }

      if (params.args !== undefined && !Array.isArray(params.args)) {
        throw new Error('args must be an array');
      }
      const args = Array.isArray(params.args) ? params.args : [];
      if (!Array.isArray(params.argumentTypes)) {
        throw new Error('argumentTypes array is required (use [] for no arguments)');
      }
      const wantedTypes = params.argumentTypes.map(normalizeTypeName);
      if (wantedTypes.length !== args.length) {
        throw new Error('argumentTypes length ' + wantedTypes.length + ' does not match args length ' + args.length);
      }
      const wantedReturn = params.returnType ? normalizeTypeName(params.returnType) : null;

      let receiver = null;
      if (kind === 'instance') {
        if (params.receiver === undefined || params.receiver === null) {
          throw new Error('receiver handle is required for instance calls');
        }
        receiver = resolveRef(params.receiver, 'receiver');
      }

      return ctx.withJava(function () {
        let wrapper;
        try {
          wrapper = ctx.Java.use(className);
        } catch (e) {
          throw new Error('class not resolvable in target: ' + className + ' (' + String(e && e.message ? e.message : e) + ')');
        }

        let dispatcher;
        if (kind === 'constructor') {
          dispatcher = wrapper.$new;
        } else {
          dispatcher = wrapper[methodName];
        }
        if (typeof dispatcher !== 'function' || !Array.isArray(dispatcher.overloads)) {
          throw new Error('method not found on ' + className + ': ' + methodName);
        }

        const expectedType = kind === 'constructor'
          ? CONSTRUCTOR_METHOD
          : (kind === 'static' ? STATIC_METHOD : INSTANCE_METHOD);
        const kindOverloads = dispatcher.overloads.filter(function (ov) {
          return ov && ov.type === expectedType;
        });
        const matches = kindOverloads.filter(function (ov) {
          const argTypes = (ov.argumentTypes || []).map(typeNameOf);
          if (argTypes.length !== wantedTypes.length) return false;
          for (let i = 0; i < argTypes.length; i++) {
            if (argTypes[i] !== wantedTypes[i]) return false;
          }
          if (wantedReturn && typeNameOf(ov.returnType) !== wantedReturn) return false;
          return true;
        });
        if (matches.length === 0) {
          const label = kind === 'constructor' ? className + '.<init>' : className + '.' + methodName;
          throw new Error('no ' + kind + ' overload matches ' + label + '(' + wantedTypes.join(',') + '); available: ' + describeOverloads(kindOverloads, kind === 'constructor' ? '<init>' : methodName));
        }
        if (matches.length > 1) {
          throw new Error('overload is ambiguous: ' + describeOverloads(matches, kind === 'constructor' ? '<init>' : methodName));
        }

        const selected = matches[0];
        const javaArgs = [];
        for (let i = 0; i < args.length; i++) {
          javaArgs.push(toJavaArg(args[i], wantedTypes[i]));
        }
        const signature = overloadSignature(selected, kind === 'constructor' ? '<init>' : methodName);
        const target = kind === 'instance' ? receiver : wrapper;
        let result;
        try {
          result = selected.apply(target, javaArgs);
        } catch (e) {
          const message = String(e && e.message ? e.message : e);
          throw new Error(kind + ' call failed: ' + signature + ': ' + message);
        }

        const described = describeResult(result);
        const response = {
          kind: kind,
          className: className,
          method: kind === 'constructor' ? '<init>' : methodName,
          signature: signature,
          returnType: typeNameOf(selected.returnType)
        };
        for (const key in described) response[key] = described[key];
        return response;
      });
    },

    'java.refs': function () {
      const now = Date.now();
      const handles = [];
      for (const entry of refs.values()) {
        handles.push({
          ref: entry.id,
          className: entry.className,
          ageMs: Math.max(0, now - entry.createdAt)
        });
      }
      return { handles: handles, count: handles.length, capacity: MAX_REFS };
    },

    'java.release': function (params) {
      const id = parseRefId(params && (params.ref !== undefined ? params.ref : params.id), 'ref');
      const removed = refs.delete(id);
      return { released: removed, ref: id, remaining: refs.size };
    },

    'java.clear': function () {
      const cleared = clearRefs();
      return { cleared: cleared };
    }
  };
}
