function typeName(type) {
  if (!type) return '?';
  return String(type.className || type.name || type);
}

function readOverloads(dispatcher) {
  const out = [];
  const overloads = dispatcher.overloads || [];
  for (let i = 0; i < overloads.length; i++) {
    const ov = overloads[i];
    const args = [];
    const argTypes = ov.argumentTypes || [];
    for (let j = 0; j < argTypes.length; j++) args.push(typeName(argTypes[j]));
    out.push({
      argumentTypes: args,
      returnType: typeName(ov.returnType),
      signature: (ov.methodName || '?') + '(' + args.join(',') + ')' + typeName(ov.returnType)
    });
  }
  return out;
}

const IDENTIFIER = /^[A-Za-z_$][A-Za-z0-9_$]*$/;

export function createClassHandlers(ctx) {
  function withClass(name, fn) {
    if (typeof name !== 'string' || !name.trim()) {
      throw new Error('class name is required');
    }
    const className = name.trim();
    return ctx.withJava(function () {
      let wrapper;
      try {
        wrapper = ctx.Java.use(className);
      } catch (e) {
        throw new Error('class not resolvable in target: ' + className + ' (' + String(e && e.message ? e.message : e) + ')');
      }
      return fn(wrapper, className);
    });
  }

  // Preferred source is a method-name hint list from static DEX analysis. When
  // absent, ART's method enumeration is used as a seed. The seed can be
  // incomplete for some framework classes (observed: Bundle.putString is not
  // listed although the wrapper resolves it), so the response says so.
  function seedMethodNames(className) {
    const groups = ctx.Java.enumerateMethods(className + '!*');
    const names = [];
    const seen = {};
    for (let i = 0; i < groups.length; i++) {
      const classes = groups[i].classes || [];
      for (let j = 0; j < classes.length; j++) {
        const entry = classes[j];
        if (entry.name !== className) continue;
        const methods = entry.methods || [];
        for (let k = 0; k < methods.length; k++) {
          const methodName = String(methods[k]);
          if (!seen[methodName]) {
            seen[methodName] = true;
            names.push(methodName);
          }
        }
      }
    }
    return { names: names, source: 'art-enumeration', possiblyIncomplete: true };
  }

  return {
    'classes.exists': function (params) {
      const name = (params && params.name) || '';
      try {
        return withClass(name, function () {
          return { name: String(name).trim(), exists: true };
        });
      } catch (e) {
        return { name: String(name).trim(), exists: false, error: String(e && e.message ? e.message : e) };
      }
    },

    'classes.inspect': function (params) {
      const name = (params && params.name) || '';
      const hints = Array.isArray(params && params.methodNames)
        ? params.methodNames.map(String).filter(function (n) { return n.length > 0; })
        : null;
      return withClass(name, function (wrapper, className) {
        let names;
        let nameSource;
        let possiblyIncomplete = false;
        if (hints) {
          names = [];
          const seen = {};
          for (let i = 0; i < hints.length; i++) {
            const hint = hints[i] === '<init>' ? '$init' : hints[i];
            if (hint === '<clinit>' || !IDENTIFIER.test(hint)) continue;
            if (!seen[hint]) {
              seen[hint] = true;
              names.push(hint);
            }
          }
          nameSource = 'host-hints';
        } else {
          const seeded = seedMethodNames(className);
          names = [];
          for (let i = 0; i < seeded.names.length; i++) {
            const hint = seeded.names[i] === '<init>' ? '$init' : seeded.names[i];
            if (hint === '<clinit>' || !IDENTIFIER.test(hint)) continue;
            names.push(hint);
          }
          nameSource = seeded.source;
          possiblyIncomplete = seeded.possiblyIncomplete;
        }

        const methods = [];
        const skipped = [];
        for (let i = 0; i < names.length; i++) {
          const key = names[i];
          const exposed = key === '$init' ? '<init>' : key;
          let dispatcher;
          try {
            dispatcher = wrapper[key];
          } catch (e) {
            skipped.push({ name: exposed, error: String(e && e.message ? e.message : e).slice(0, 160) });
            continue;
          }
          if (typeof dispatcher === 'function' && Array.isArray(dispatcher.overloads)) {
            const overloads = readOverloads(dispatcher);
            for (let j = 0; j < overloads.length; j++) {
              overloads[j].signature = exposed + overloads[j].signature.slice(overloads[j].signature.indexOf('('));
            }
            methods.push({ name: exposed, overloads: overloads });
          } else {
            skipped.push({ name: exposed, error: 'no method dispatcher' });
          }
        }
        methods.sort(function (a, b) { return a.name < b.name ? -1 : a.name > b.name ? 1 : 0; });
        return {
          name: className,
          source: 'live',
          declaredOnly: true,
          methodSource: nameSource,
          possiblyIncomplete: possiblyIncomplete,
          methodCount: methods.length,
          methods: methods,
          skipped: skipped,
          note: 'Live inspection resolves method overloads through wrapper metadata. Field values are not read: bridge field access is unstable on this ART build.',
          experimental: false
        };
      });
    },

    // Optional live enumeration. Expensive on a full WhatsApp process; the
    // host labels the result experimental and static DEX search is the default.
    'classes.loaded': function (params) {
      const prefix = String((params && params.prefix) || 'com.whatsapp');
      const limit = Math.max(1, Math.min(5000, Number((params && params.limit) || 1000)));
      return new Promise(function (resolve, reject) {
        if (!ctx.Java.available) {
          reject(new Error('Java VM is not available in this process'));
          return;
        }
        const names = [];
        let scanned = 0;
        try {
          ctx.Java.enumerateLoadedClasses({
            onMatch: function (name) {
              scanned++;
              if (prefix === '' || name.indexOf(prefix) === 0) {
                if (names.length < limit) names.push(name);
              }
            },
            onComplete: function () {
              names.sort();
              resolve({
                prefix: prefix,
                loaded: names,
                count: names.length,
                scanned: scanned,
                truncated: names.length >= limit,
                experimental: true
              });
            }
          });
        } catch (e) {
          reject(e);
        }
      });
    }
  };
}
