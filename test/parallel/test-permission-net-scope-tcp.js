'use strict';

const common = require('../common');
const { isMainThread } = require('worker_threads');

if (!isMainThread) {
  common.skip('This test only works on a main thread');
}

const assert = require('assert');
const { spawn, spawnSync } = require('child_process');
const { once } = require('events');
const http = require('http');
const net = require('net');

// Connections are allowed to the address and port of a rule only.
if (process.argv[2] === 'connect') {
  const [allowedPort, deniedPort] = process.argv.slice(3).map(Number);
  net.connect(allowedPort, '127.0.0.1')
    .on('connect', common.mustCall())
    .resume();

  net.connect(deniedPort, '127.0.0.1')
    .on('connect', common.mustNotCall())
    .on('error', common.mustCall((err) => {
      assert.strictEqual(err.code, 'ERR_ACCESS_DENIED');
      assert.strictEqual(err.syscall, 'connect');
    }));

  net.connect(allowedPort, '127.0.0.2')
    .on('connect', common.mustNotCall())
    .on('error', common.mustCall((err) => {
      assert.strictEqual(err.code, 'ERR_ACCESS_DENIED');
    }));

  http.get(`http://127.0.0.1:${allowedPort}/`, common.mustCall((res) => {
    assert.strictEqual(res.statusCode, 200);
    res.resume();
  }));

  http.get(`http://127.0.0.1:${deniedPort}/`)
    .on('response', common.mustNotCall())
    .on('error', common.mustCall((err) => {
      assert.strictEqual(err.code, 'ERR_ACCESS_DENIED');
    }));

  // A host name is resolved before connecting, which rules for IP addresses do
  // not allow.
  net.connect(allowedPort, 'localhost')
    .on('connect', common.mustNotCall())
    .on('error', common.mustCall((err) => {
      assert.strictEqual(err.code, 'ERR_ACCESS_DENIED');
      assert.strictEqual(err.syscall, 'getaddrinfo');
    }));

  return;
}

// Servers are allowed to listen on the address and port of a rule only.
if (process.argv[2] === 'listen') {
  const server = net.createServer();
  server.listen(0, '127.0.0.1', common.mustCall(() => server.close()));

  assert.throws(() => net.createServer().listen(0), {
    code: 'ERR_ACCESS_DENIED',
    permission: 'Net',
  });

  process.on('uncaughtException', common.mustCall((err) => {
    assert.strictEqual(err.code, 'ERR_ACCESS_DENIED');
    assert.strictEqual(err.permission, 'Net');
    assert.strictEqual(err.resource, '127.0.0.1:8080');
  }));
  net.createServer().listen(8080, '127.0.0.1', common.mustNotCall());

  return;
}

function run(flag, ...args) {
  const { status, stderr } = spawnSync(
    process.execPath,
    ['--permission', '--allow-fs-read=*', flag, __filename, ...args],
    { encoding: 'utf8' },
  );
  assert.strictEqual(status, 0, stderr);
}

// The servers below must keep running while the child process connects.
function runAsync(flag, ...args) {
  const child = spawn(
    process.execPath,
    ['--permission', '--allow-fs-read=*', flag, __filename, ...args],
    { stdio: ['ignore', 'ignore', 'pipe'] },
  );
  let stderr = '';
  child.stderr.setEncoding('utf8').on('data', (chunk) => { stderr += chunk; });
  return once(child, 'close').then(([status]) => {
    assert.strictEqual(status, 0, stderr);
  });
}

run('--allow-net=127.0.0.1:0', 'listen');

const allowed = http.createServer((req, res) => res.end());
const denied = net.createServer(common.mustNotCall());

allowed.listen(0, '127.0.0.1', common.mustCall(() => {
  denied.listen(0, '127.0.0.1', common.mustCall(async () => {
    const allowedPort = allowed.address().port;
    const deniedPort = denied.address().port;

    await runAsync(`--allow-net=127.0.0.1:${allowedPort}`,
                   'connect', allowedPort, deniedPort);
    await runAsync(`--allow-net=10.0.0.1,[::ffff:127.0.0.1]:${allowedPort}`,
                   'connect', allowedPort, deniedPort);

    allowed.closeAllConnections();
    allowed.close();
    denied.close();
  }));
}));
