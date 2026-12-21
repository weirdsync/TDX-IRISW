import test from 'node:test';
import assert from 'node:assert/strict';

import { createInvokeHandlers } from '../src/handlers/invoke.js';
import { createHookHandlers } from '../src/handlers/hooks.js';

const CONSTRUCTOR_METHOD = 1;
const STATIC_METHOD = 2;
const INSTANCE_METHOD = 3;

function makeOverload(name, type, argumentTypes, returnType, impl) {
  const fn = function (...args) {
    return impl.apply(this, args);
  };
  fn.methodName = name;
  fn.type = type;
  fn.argumentTypes = argumentTypes.map(function (className) { return { className: className, name: className }; });
  fn.returnType = { className: returnType, name: returnType };
  return fn;
}

function makeDispatcher(overloads) {
  const fn = function () {};
  fn.overloads = overloads;
  return fn;
}

function makeClass(className, methods, constructors) {
  const wrapper = { $className: className };
  for (const name of Object.keys(methods || {})) {
    wrapper[name] = makeDispatcher(methods[name]);
  }
  wrapper.$new = makeDispatcher(constructors || []);
  return wrapper;
}

function makeHarness(classes) {
  const wrappers = {};
  for (const name of Object.keys(classes)) wrappers[name] = classes[name];
  const captures = new Map();
  const ctx = {
    captures: captures,
    withJava: function (fn) { return fn(); },
    onShutdown: function () {},
    Java: {
      use: function (name) {
        if (!wrappers[name]) throw new Error('No class ' + name);
        return wrappers[name];
      }
    }
  };
  return { ctx: ctx, handlers: createInvokeHandlers(ctx) };
}

test('hook capture redacts string arguments by default', function () {
  globalThis.Process = { getCurrentThreadId: function () { return 1; } };
  const overload = makeOverload('take', INSTANCE_METHOD, ['java.lang.String'], 'void', function () {});
  const box = makeClass('X.Box', { take: [overload] });
  const ctx = {
    Java: { use: function () { return box; } },
    withJava: function (fn) { return fn(); },
    onShutdown: function () {},
    captures: new Map(),
    capture: function () { return null; },
    emit: function () {}
  };
  const handlers = createHookHandlers(ctx);
  const added = handlers['hooks.add']({ className: 'X.Box', methodName: 'take', mode: 'observe', argumentTypes: ['java.lang.String'], maxHits: 2 });
  const receiver = { take: function () {} };
  overload.implementation.call(receiver, 'private-message');
  const event = handlers['hooks.history']({ limit: 1 }).events[0];
  assert.deepEqual(event.args[0], { type: 'java.lang.String', length: 15, redacted: true });
  handlers['hooks.remove']({ id: added.hook.id });
  delete globalThis.Process;
});

test('static call selects the exact overload and normalizes descriptors', function () {
  const sample = makeClass('X.Sample', {
    add: [
      makeOverload('add', STATIC_METHOD, ['int', 'int'], 'int', function (a, b) { return a + b; }),
      makeOverload('add', STATIC_METHOD, ['int', 'int', 'int'], 'int', function (a, b, c) { return a + b + c; })
    ]
  });
  const h = makeHarness({ 'X.Sample': sample }).handlers;
  const out = h['java.invoke']({
    className: 'LX/Sample;',
    kind: 'static',
    method: 'add',
    argumentTypes: ['int', 'int'],
    args: [2, 3]
  });
  assert.equal(out.value, 5);
  assert.equal(out.valueKind, 'number');
  assert.equal(out.signature, 'add(int,int)int');
  assert.equal(out.kind, 'static');
  assert.equal(out.className, 'X.Sample');
});

test('constructor result is stored as a handle and accepted by instance calls', function () {
  const box = makeClass('X.Box', {
    get: [
      makeOverload('get', INSTANCE_METHOD, [], 'java.lang.String', function () { return this.text; })
    ]
  }, [
    makeOverload('$new', CONSTRUCTOR_METHOD, ['java.lang.String'], 'X.Box', function (text) {
      return { $className: 'X.Box', text: text };
    })
  ]);
  const h = makeHarness({ 'X.Box': box }).handlers;
  const built = h['java.invoke']({
    className: 'X.Box',
    kind: 'constructor',
    argumentTypes: ['java.lang.String'],
    args: ['hello']
  });
  assert.equal(built.kind, 'constructor');
  assert.equal(built.method, '<init>');
  assert.equal(built.returnType, 'X.Box');
  assert.equal(built.objectClass, 'X.Box');
  assert.equal(built.ref, 1);
  assert.equal(built.value, undefined);

  const list = h['java.refs']();
  assert.equal(list.count, 1);
  assert.equal(list.handles[0].className, 'X.Box');

  const read = h['java.invoke']({
    className: 'X.Box',
    kind: 'instance',
    method: 'get',
    receiver: { $ref: 1 },
    argumentTypes: [],
    args: []
  });
  assert.equal(read.value, 'hello');
  assert.equal(read.signature, 'get()java.lang.String');

  assert.equal(h['java.release']({ ref: 1 }).released, true);
  assert.throws(function () {
    h['java.invoke']({
      className: 'X.Box',
      kind: 'instance',
      method: 'get',
      receiver: { $ref: 1 },
      argumentTypes: [],
      args: []
    });
  }, /unknown handle 1/);
});

test('refs and captured objects can be passed as object arguments', function () {
  const holder = { $className: 'X.Item', tag: 'item-1' };
  const box = makeClass('X.Box', {
    id: [
      makeOverload('id', INSTANCE_METHOD, [], 'java.lang.String', function () { return this.tag; })
    ]
  }, []);
  const echo = makeClass('X.Echo', {
    pass: [
      makeOverload('pass', STATIC_METHOD, ['java.lang.Object'], 'java.lang.Object', function (value) { return value; })
    ]
  });
  const harness = makeHarness({ 'X.Box': box, 'X.Echo': echo });
  harness.ctx.captures.set(7, { obj: holder, className: 'X.Item', meta: {}, time: Date.now() });
  const h = harness.handlers;

  const passed = h['java.invoke']({
    className: 'X.Echo',
    kind: 'static',
    method: 'pass',
    argumentTypes: ['java.lang.Object'],
    args: [{ $capture: 7 }]
  });
  assert.equal(passed.objectClass, 'X.Item');
  assert.equal(passed.ref, 1);

  const id = h['java.invoke']({
    className: 'X.Box',
    kind: 'instance',
    method: 'id',
    receiver: { $ref: passed.ref },
    argumentTypes: [],
    args: []
  });
  assert.equal(id.value, 'item-1');

  const relayed = h['java.invoke']({
    className: 'X.Echo',
    kind: 'static',
    method: 'pass',
    argumentTypes: ['java.lang.Object'],
    args: [{ $ref: passed.ref }]
  });
  assert.equal(relayed.objectClass, 'X.Item');
  assert.equal(relayed.ref, 2);
});

test('rejects bad specs, types, kind and unknown overloads without echoing values', function () {
  const sample = makeClass('X.Sample', {
    take: [
      makeOverload('take', STATIC_METHOD, ['int'], 'void', function () { return undefined; }),
      makeOverload('take', INSTANCE_METHOD, ['int'], 'void', function () { return undefined; })
    ],
    both: [
      makeOverload('both', STATIC_METHOD, ['int'], 'int', function () { return 1; }),
      makeOverload('both', STATIC_METHOD, ['int'], 'java.lang.String', function () { return 'two'; })
    ]
  });
  const h = makeHarness({ 'X.Sample': sample }).handlers;

  assert.throws(function () { h['java.invoke']({ className: 'X.Sample', kind: 'static', method: 'take', args: [1] }); },
    /argumentTypes array is required/);
  assert.throws(function () { h['java.invoke']({ className: 'X.Sample', kind: 'static', method: 'take', argumentTypes: ['int'], args: ['secret-value'] }); },
    /expected int argument/);
  assert.throws(function () { h['java.invoke']({ className: 'X.Sample', kind: 'static', method: 'take', argumentTypes: ['int'], args: [null] }); },
    /null is not valid for primitive int/);
  assert.throws(function () { h['java.invoke']({ className: 'X.Sample', kind: 'static', method: 'take', argumentTypes: ['java.lang.String'], args: ['secret-value'] }); },
    function (err) {
      assert.match(err.message, /no static overload matches X\.Sample\.take\(java\.lang\.String\)/);
      assert.match(err.message, /take\(int\)void/);
      assert.doesNotMatch(err.message, /secret-value/);
      return true;
    });
  assert.throws(function () { h['java.invoke']({ className: 'X.Sample', kind: 'constructor', method: 'take', argumentTypes: [], args: [] }); },
    /does not take a method name/);
  assert.throws(function () { h['java.invoke']({ className: 'X.Sample', kind: 'instance', method: 'take', argumentTypes: ['int'], args: [1] }); },
    /receiver handle is required/);
  assert.throws(function () { h['java.invoke']({ className: 'X.Sample', kind: 'static', method: 'take', argumentTypes: ['int'], args: [{ $ref: 99 }] }); },
    /unknown handle 99/);
  assert.throws(function () { h['java.invoke']({ className: 'X.Sample', kind: 'static', method: 'take', argumentTypes: ['int'], args: [[]] }); },
    /argument must be a JSON primitive/);

  const one = h['java.invoke']({ className: 'X.Sample', kind: 'static', method: 'both', argumentTypes: ['int'], args: [1], returnType: 'int' });
  assert.equal(one.value, 1);
  assert.equal(one.returnType, 'int');

  assert.throws(function () {
    h['java.invoke']({
      className: 'X.Sample',
      kind: 'instance',
      method: 'both',
      receiver: { $ref: 99 },
      argumentTypes: ['int'],
      args: [1]
    });
  }, /unknown handle 99/);
});

test('void, null, long and clear results stay JSON-serializable', function () {
  const sample = makeClass('X.Sample', {
    nothing: [
      makeOverload('nothing', STATIC_METHOD, [], 'void', function () { return undefined; })
    ],
    missing: [
      makeOverload('missing', STATIC_METHOD, [], 'java.lang.String', function () { return null; })
    ],
    big: [
      makeOverload('big', STATIC_METHOD, [], 'long', function () { return 9007199254740993n; })
    ]
  });
  const h = makeHarness({ 'X.Sample': sample }).handlers;

  const nothing = h['java.invoke']({ className: 'X.Sample', kind: 'static', method: 'nothing', argumentTypes: [], args: [] });
  assert.equal(nothing.value, null);
  assert.equal(nothing.valueKind, 'void');

  const missing = h['java.invoke']({ className: 'X.Sample', kind: 'static', method: 'missing', argumentTypes: [], args: [] });
  assert.equal(missing.value, null);
  assert.equal(missing.valueKind, 'null');

  const big = h['java.invoke']({ className: 'X.Sample', kind: 'static', method: 'big', argumentTypes: [], args: [] });
  assert.equal(big.value, '9007199254740993');
  assert.equal(big.valueKind, 'long');
  assert.doesNotThrow(function () { JSON.stringify(nothing); JSON.stringify(missing); JSON.stringify(big); });

  assert.equal(h['java.clear']().cleared, 0);
});
