export function createRuntimeHandlers(ctx, options) {
  const startedAt = (options && options.startedAt) || Date.now();

  return {
    'runtime.ping': function () {
      return { pong: true, time: Date.now(), pid: Process.id };
    },

    'runtime.info': function () {
      const info = {
        pid: Process.id,
        arch: Process.arch,
        platform: Process.platform,
        pageSize: Process.pageSize,
        pointerSize: Process.pointerSize,
        javaAvailable: !!ctx.Java.available,
        startedAt: startedAt,
        uptimeMs: Date.now() - startedAt,
        agent: '0.1.0'
      };

      if (!ctx.Java.available) {
        return info;
      }

      ctx.withJava(function () {
        const ActivityThread = ctx.Java.use('android.app.ActivityThread');
        const app = ActivityThread.currentApplication();
        if (app) {
          info.packageName = String(app.getPackageName());
          info.applicationClass = String(app.getClass().getName());
          info.classLoaderAvailable = !!app.getClassLoader();
        }
        try {
          info.processName = String(ActivityThread.currentProcessName());
        } catch (e) {
          info.processName = null;
        }
      });

      return info;
    },

    // Diagnostic helper: exercises the Java bridge and a real framework class
    // without touching WhatsApp code or data. Used to confirm that a hook
    // installed on android.os.Bundle.putString fires and forwards.
    'selftest.bundle': function () {
      return ctx.withJava(function () {
        const Bundle = ctx.Java.use('android.os.Bundle');
        const bundle = Bundle.$new();
        const key = 'irisw.selftest';
        const value = 'ok-' + Date.now();
        bundle.putString(key, value);
        const readBack = bundle.getString(key);
        return {
          key: key,
          stored: value,
          readBack: readBack === null ? null : String(readBack),
          size: bundle.size()
        };
      });
    },

    // Framework-only Java stack of the calling thread.
    'runtime.javaStack': function (params) {
      const limit = Math.max(1, Math.min(60, Number((params && params.limit) || 24)));
      return ctx.withJava(function () {
        const Log = ctx.Java.use('android.util.Log');
        const Throwable = ctx.Java.use('java.lang.Throwable');
        const text = String(Log.getStackTraceString(Throwable.$new()));
        return { stack: text.split('\n').slice(0, limit) };
      });
    }
  };
}
