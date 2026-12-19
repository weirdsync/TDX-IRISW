// Shared context passed to every handler module.

export function createContext({ Java, emit }) {
  const cleanupTasks = [];

  const ctx = {
    Java,
    emit: emit || function () {},
    captures: new Map(),
    nextCaptureId: 1,

    // Store a reference to a Java wrapper object captured from a hook. The
    // object itself is never touched here; only its class name is recorded.
    capture(obj, meta) {
      if (obj === null || typeof obj !== 'object') return null;
      let className;
      try {
        className = obj.$className;
      } catch (e) {
        return null;
      }
      if (typeof className !== 'string' || !className) return null;
      if (ctx.captures.size >= 24) return null;
      const id = ctx.nextCaptureId++;
      ctx.captures.set(id, { obj: obj, className: className, meta: meta || {}, time: Date.now() });
      return id;
    },

    // Run fn with a JNI environment on the current thread. All Java.use wrapper
    // introspection happens here. We deliberately avoid java.lang.reflect.
    withJava(fn) {
      if (!Java.available) {
        throw new Error('Java VM is not available in this process');
      }
      let value;
      let failure = null;
      let failed = false;
      Java.performNow(function () {
        try {
          value = fn();
        } catch (e) {
          failed = true;
          failure = e;
        }
      });
      if (failed) throw failure;
      return value;
    },

    onShutdown(fn) {
      cleanupTasks.push(fn);
    },

    runCleanup() {
      while (cleanupTasks.length) {
        const fn = cleanupTasks.pop();
        try { fn(); } catch (e) {}
      }
    }
  };

  return ctx;
}
