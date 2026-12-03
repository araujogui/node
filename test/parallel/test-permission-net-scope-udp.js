'use strict';

const common = require('../common');
const { isMainThread } = require('worker_threads');

if (!isMainThread) {
  common.skip('This test only works on a main thread');
}

const assert = require('assert');
const { spawnSync } = require('child_process');
const dgram = require('dgram');

// A socket can only be bound to the address and port of a rule.
if (process.argv[2] === 'bind') {
  const allowed = dgram.createSocket('udp4');
  allowed.bind(0, '127.0.0.1', common.mustCall(() => allowed.close()));

  const denied = dgram.createSocket('udp4');
  denied.on('error', common.mustCall((err) => {
    assert.strictEqual(err.code, 'ERR_ACCESS_DENIED');
  }));
  denied.bind(0, '0.0.0.0', common.mustNotCall());

  return;
}

// Datagrams can only be sent to the address and port of a rule.
if (process.argv[2] === 'send') {
  const [allowedPort, deniedPort] = process.argv.slice(3).map(Number);
  const socket = dgram.createSocket('udp4');
  process.on('uncaughtException', common.mustCall((err) => {
    assert.strictEqual(err.code, 'ERR_ACCESS_DENIED');
    assert.strictEqual(err.permission, 'Net');
    assert.strictEqual(err.resource, `127.0.0.1:${deniedPort}`);
    socket.close();
  }));
  socket.bind(0, '127.0.0.1', common.mustCall(() => {
    socket.send('allowed', allowedPort, '127.0.0.1', common.mustSucceed(() => {
      socket.send('denied', deniedPort, '127.0.0.1', common.mustNotCall());
    }));
  }));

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

run('--allow-net=127.0.0.1:0', 'bind');

const receiver = dgram.createSocket('udp4');
const other = dgram.createSocket('udp4');
other.on('message', common.mustNotCall());
receiver.on('message', common.mustCall((message) => {
  assert.strictEqual(message.toString(), 'allowed');
  receiver.close();
  other.close();
}));

receiver.bind(0, '127.0.0.1', common.mustCall(() => {
  other.bind(0, '127.0.0.1', common.mustCall(() => {
    const allowedPort = receiver.address().port;
    run(`--allow-net=127.0.0.1:0,127.0.0.1:${allowedPort}`,
        'send', allowedPort, other.address().port);
  }));
}));
