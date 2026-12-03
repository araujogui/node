// Flags: --permission --allow-fs-read=* --allow-net=127.0.0.1:8080,10.0.0.1,[::1]:443,::2,0.0.0.0:0
'use strict';

const common = require('../common');
const { isMainThread } = require('worker_threads');

if (!isMainThread) {
  common.skip('This test only works on a main thread');
}

const assert = require('assert');

const { has } = process.permission;

// Not everything is allowed.
assert.strictEqual(has('net'), false);

// A rule with a port allows that port only.
assert.strictEqual(has('net', '127.0.0.1:8080'), true);
assert.strictEqual(has('net', '127.0.0.1:8081'), false);
assert.strictEqual(has('net', '127.0.0.1:0'), false);
assert.strictEqual(has('net', '127.0.0.1'), false);
assert.strictEqual(has('net', '[::1]:443'), true);
assert.strictEqual(has('net', '[::1]:80'), false);
assert.strictEqual(has('net', '::1'), false);
assert.strictEqual(has('net', '[::1]'), false);
assert.strictEqual(has('net', '0.0.0.0:0'), true);
assert.strictEqual(has('net', '0.0.0.0:80'), false);

// A rule without a port allows every port.
assert.strictEqual(has('net', '10.0.0.1'), true);
assert.strictEqual(has('net', '10.0.0.1:0'), true);
assert.strictEqual(has('net', '10.0.0.1:65535'), true);
assert.strictEqual(has('net', '::2'), true);
assert.strictEqual(has('net', '[::2]'), true);
assert.strictEqual(has('net', '[0:0:0:0:0:0:0:2]:9'), true);

// An IPv4 address and its IPv4-mapped IPv6 form are the same address.
assert.strictEqual(has('net', '[::ffff:127.0.0.1]:8080'), true);
assert.strictEqual(has('net', '[::ffff:127.0.0.1]:8081'), false);
assert.strictEqual(has('net', '::ffff:10.0.0.1'), true);

// Other addresses, and anything that is not an IP address.
assert.strictEqual(has('net', '10.0.0.2:8080'), false);
assert.strictEqual(has('net', '[::3]:443'), false);
assert.strictEqual(has('net', 'localhost'), false);
assert.strictEqual(has('net', 'localhost:8080'), false);
assert.strictEqual(has('net', 'example.com:443'), false);
assert.strictEqual(has('net', '/tmp/server.sock'), false);
assert.strictEqual(has('net', '*'), false);
assert.strictEqual(has('net', '127.0.0.1:8080,10.0.0.1'), false);
assert.strictEqual(has('net', '127.0.0.1:80800'), false);
assert.strictEqual(has('net', ''), false);

// A URL stands for its host and its port, or the default port of its scheme.
assert.strictEqual(has('net', new URL('http://127.0.0.1:8080/path?query')), true);
assert.strictEqual(has('net', new URL('http://127.0.0.1/')), false);
assert.strictEqual(has('net', new URL('https://[::1]/')), true);
assert.strictEqual(has('net', new URL('wss://[::1]/')), true);
assert.strictEqual(has('net', new URL('http://[::1]/')), false);
assert.strictEqual(has('net', new URL('ws://[::1]:443/')), true);
assert.strictEqual(has('net', new URL('http://10.0.0.1/')), true);
assert.strictEqual(has('net', new URL('tcp://10.0.0.1')), true);
assert.strictEqual(has('net', new URL('tcp://127.0.0.1')), false);
assert.strictEqual(has('net', new URL('https://example.com/')), false);

assert.strictEqual(has('net', Buffer.from('127.0.0.1:8080')), true);
assert.strictEqual(has('net', Buffer.from('127.0.0.1:8081')), false);
