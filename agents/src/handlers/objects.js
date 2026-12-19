function isJavaObject(value) {
  return value !== null && typeof value === 'object' && typeof value.$className === 'string';
}

function describe(value) {
  if (value === null || value === undefined) return value === null ? null : undefined;
  const kind = typeof value;
  if (kind === 'string') return value.length > 300 ? value.slice(0, 300) + '...' : value;
  if (kind === 'number' || kind === 'boolean') return value;
  if (kind === 'bigint') return String(value);
  if (isJavaObject(value)) return { $className: value.$className };
  if (Array.isArray(value)) return { $array: value.length };
  return { $type: kind };
}

export function createObjectHandlers(ctx) {
  function lookupClassFields(wrapper) {
    const names = Object.getOwnPropertyNames(wrapper);
    const fields = [];
    for (let i = 0; i < names.length; i++) {
      const key = names[i];
      if (key.charAt(0) === '$' || key === 'constructor' || key === 'class') continue;
      let value;
      try {
        value = wrapper[key];
      } catch (e) {
        continue;
      }
      if (typeof value !== 'function' && value && typeof value === 'object' && 'value' in value) {
        fields.push(key);
      }
    }
    fields.sort();
    return fields;
  }

  return {
    'objects.list': function () {
      const out = [];
      for (const entry of ctx.captures.entries()) {
        const id = entry[0];
        const capture = entry[1];
        out.push({
          id: id,
          className: capture.className,
          hookId: capture.meta.hookId,
          source: capture.meta.source,
          index: capture.meta.index === undefined ? null : capture.meta.index,
          time: capture.time
        });
      }
      return { captures: out, count: out.length, experimental: true };
    },

    // Reads instance fields through the Frida bridge field accessors. This is
    // gated behind an explicit bootstrap flag because creating bridge field
    // wrappers calls java.lang.reflect.Field.getGenericType through JNI and
    // that SIGSEGVs this ART build (verified on 2.26.49.97 / Android 16).
    'objects.inspect': function (params) {
      if (!ctx.experimentalObjectFields) {
        throw new Error('object field inspection is disabled: bridge field access crashes this ART build (see knowledge base limit-object-fields)');
      }
      const id = Number(params && params.id);
      const capture = ctx.captures.get(id);
      if (!capture) throw new Error('no captured object with id ' + String(params && params.id));
      const maxFields = Math.max(1, Math.min(60, Number((params && params.maxFields) || 30)));
      const wanted = Array.isArray(params && params.fields) ? params.fields.map(String) : null;
      return ctx.withJava(function () {
        const wrapper = ctx.Java.use(capture.className);
        let fieldNames = lookupClassFields(wrapper);
        if (wanted) fieldNames = fieldNames.filter(function (n) { return wanted.indexOf(n) !== -1; });
        const out = [];
        const skipped = [];
        for (let i = 0; i < fieldNames.length && out.length < maxFields; i++) {
          const name = fieldNames[i];
          try {
            const value = capture.obj[name];
            out.push({ name: name, value: describe(value) });
          } catch (e) {
            skipped.push({ name: name, error: String(e && e.message ? e.message : e).slice(0, 160) });
          }
        }
        return {
          id: id,
          className: capture.className,
          totalFields: fieldNames.length,
          fields: out,
          skipped: skipped,
          experimental: true
        };
      });
    },

    'objects.clear': function () {
      const count = ctx.captures.size;
      ctx.captures.clear();
      ctx.nextCaptureId = 1;
      return { cleared: count };
    }
  };
}
