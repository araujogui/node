'use strict';

const common = require('../common');
const { isMainThread } = require('worker_threads');

if (!isMainThread) {
  common.skip('This test only works on a main thread');
}

const assert = require('assert');
const { spawnSync } = require('child_process');
const net = require('net');

const { has, drop } = process.permission ?? {};

// Only a rule that was granted can be dropped.
if (process.argv[2] === 'rules') {
  drop('net', '127.0.0.1');
  drop('net', '127.0.0.1:1');
  drop('net', '10.0.0.1:80');
  drop('net', '[::ffff:127.0.0.1]:8080');
  drop('net', 'example.com');
  drop('net', '*');
  assert.strictEqual(has('net', '127.0.0.1:8080'), true);
  assert.strictEqual(has('net', '127.0.0.1:8081'), true);
  assert.strictEqual(has('net', '10.0.0.1:80'), true);
  assert.strictEqual(has('net', '[::1]:443'), true);

  drop('net', '127.0.0.1:8080');
  assert.strictEqual(has('net', '127.0.0.1:8080'), false);
  assert.strictEqual(has('net', '127.0.0.1:8081'), true);

  drop('net', '10.0.0.1');
  assert.strictEqual(has('net', '10.0.0.1:80'), false);
  assert.strictEqual(has('net', '10.0.0.1'), false);

  drop('net', new URL('https://[::1]/'));
  assert.strictEqual(has('net', '[::1]:443'), false);
  assert.strictEqual(has('net', '127.0.0.1:8081'), true);

  // Without a reference, everything is dropped.
  drop('net');
  assert.strictEqual(has('net', '127.0.0.1:8081'), false);
  assert.strictEqual(has('net'), false);

  return;
}

// A rule that was dropped stops allowing new connections.
if (process.argv[2] === 'connect') {
  const server = net.createServer();
  server.listen(0, '127.0.0.1', common.mustCall(() => {
    const { port } = server.address();
    const first = net.connect(port, '127.0.0.1', common.mustCall(() => {
      drop('net', '127.0.0.1');
      net.connect(port, '127.0.0.1')
        .on('connect', common.mustNotCall())
        .on('error', common.mustCall((err) => {
          assert.strictEqual(err.code, 'ERR_ACCESS_DENIED');
          first.destroy();
          server.close();
        }));
    }));
  }));
  server.on('connection', (socket) => socket.on('error', () => {}).resume());

  return;
}

// Access to everything can only be dropped as a whole.
if (process.argv[2] === 'all') {
  drop('net', '127.0.0.1:8080');
  assert.strictEqual(has('net', '127.0.0.1:8080'), true);
  assert.strictEqual(has('net'), true);

  drop('net');
  assert.strictEqual(has('net', '127.0.0.1:8080'), false);
  assert.strictEqual(has('net'), false);

  return;
}

function run(flag, name) {
  const { status, stderr } = spawnSync(
    process.execPath,
    ['--permission', '--allow-fs-read=*', flag, __filename, name],
    { encoding: 'utf8' },
  );
  assert.strictEqual(status, 0, stderr);
}

run('--allow-net=127.0.0.1:8080,127.0.0.1:8081,10.0.0.1,[::1]:443', 'rules');
run('--allow-net=127.0.0.1', 'connect');
run('--allow-net', 'all');
