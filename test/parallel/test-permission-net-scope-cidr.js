'use strict';

const common = require('../common');
const { isMainThread } = require('worker_threads');

if (!isMainThread) {
  common.skip('This test only works on a main thread');
}

const assert = require('assert');
const { spawn } = require('child_process');
const dgram = require('dgram');
const { once } = require('events');
const net = require('net');

const { has, drop } = process.permission ?? {};

// Rules for ranges of IP addresses, as process.permission.has() sees them.
if (process.argv[2] === 'has') {
  assert.strictEqual(has('net'), false);

  // 10.0.0.0/8
  assert.strictEqual(has('net', '10.0.0.0:80'), true);
  assert.strictEqual(has('net', '10.255.255.255:80'), true);
  assert.strictEqual(has('net', '10.1.2.3'), true);
  assert.strictEqual(has('net', '[::ffff:10.1.2.3]:80'), true);
  assert.strictEqual(has('net', new URL('http://10.1.2.3/')), true);
  assert.strictEqual(has('net', '11.0.0.0:80'), false);
  assert.strictEqual(has('net', '9.255.255.255:80'), false);

  // 192.168.1.0/24:443
  assert.strictEqual(has('net', '192.168.1.1:443'), true);
  assert.strictEqual(has('net', new URL('https://192.168.1.1/')), true);
  assert.strictEqual(has('net', '192.168.1.1:80'), false);
  assert.strictEqual(has('net', '192.168.1.1'), false);
  assert.strictEqual(has('net', '192.168.2.1:443'), false);

  // [fd00::]/8:53 and 2001:db8::/32
  assert.strictEqual(has('net', '[fd12:3456::1]:53'), true);
  assert.strictEqual(has('net', '[fd12:3456::1]:54'), false);
  assert.strictEqual(has('net', '[fe80::1]:53'), false);
  assert.strictEqual(has('net', '[2001:db8:1::1]:80'), true);
  assert.strictEqual(has('net', '2001:db8:1::1'), true);
  assert.strictEqual(has('net', '[2001:db9::1]:80'), false);

  // A range as the reference stands for every address in it.
  assert.strictEqual(has('net', '10.0.0.0/8'), true);
  assert.strictEqual(has('net', '10.20.0.0/16'), true);
  assert.strictEqual(has('net', '10.20.0.0/16:80'), true);
  assert.strictEqual(has('net', '10.0.0.0/7'), false);
  assert.strictEqual(has('net', '0.0.0.0/0'), false);
  assert.strictEqual(has('net', '192.168.1.0/24:443'), true);
  assert.strictEqual(has('net', '192.168.1.0/25:443'), true);
  assert.strictEqual(has('net', '192.168.1.0/24'), false);
  assert.strictEqual(has('net', '2001:db8:ffff::/48'), true);
  assert.strictEqual(has('net', '[fd00::]/8:53'), true);
  assert.strictEqual(has('net', 'fd00::/8'), false);

  // Not ranges.
  assert.strictEqual(has('net', '10.0.0.0/33'), false);
  assert.strictEqual(has('net', '10.0.0.0/'), false);
  assert.strictEqual(has('net', 'example.com/8'), false);

  // A range is dropped as it was granted.
  drop('net', '10.1.2.3');
  drop('net', '10.20.0.0/16');
  drop('net', '10.0.0.0/8:80');
  drop('net', '192.168.1.0/24');
  assert.strictEqual(has('net', '10.1.2.3:80'), true);
  assert.strictEqual(has('net', '192.168.1.1:443'), true);
  drop('net', '10.0.0.0/8');
  assert.strictEqual(has('net', '10.1.2.3:80'), false);
  assert.strictEqual(has('net', '192.168.1.1:443'), true);
  drop('net', '192.168.1.0/24:443');
  assert.strictEqual(has('net', '192.168.1.1:443'), false);
  assert.strictEqual(has('net', '[2001:db8:1::1]:80'), true);
  return;
}

// A range allows connecting and binding to the addresses in it.
if (process.argv[2] === 'allowed') {
  const [tcpPort, udpPort] = process.argv.slice(3).map(Number);

  net.connect(tcpPort, '127.0.0.1')
    .on('connect', common.mustCall())
    .resume();

  const server = net.createServer();
  server.listen(0, '127.0.0.1', common.mustCall(() => server.close()));

  const socket = dgram.createSocket('udp4');
  socket.bind(0, '127.0.0.1', common.mustCall(() => {
    socket.send('allowed', udpPort, '127.0.0.1',
                common.mustSucceed(() => socket.close()));
  }));
  return;
}

// A range does not allow the addresses outside of it.
if (process.argv[2] === 'denied') {
  const [tcpPort] = process.argv.slice(3).map(Number);

  net.connect(tcpPort, '127.0.0.1')
    .on('connect', common.mustNotCall())
    .on('error', common.mustCall((err) => {
      assert.strictEqual(err.code, 'ERR_ACCESS_DENIED');
      assert.strictEqual(err.syscall, 'connect');
    }));

  const socket = dgram.createSocket('udp4');
  socket.on('error', common.mustCall((err) => {
    assert.strictEqual(err.code, 'ERR_ACCESS_DENIED');
  }));
  socket.bind(0, '127.0.0.1', common.mustNotCall());
  return;
}

// The servers below must keep running while the child process uses them.
function run(flags, ...args) {
  const child = spawn(
    process.execPath,
    ['--permission', '--allow-fs-read=*', ...flags, __filename, ...args],
    { stdio: ['ignore', 'ignore', 'pipe'] },
  );
  let stderr = '';
  child.stderr.setEncoding('utf8').on('data', (chunk) => { stderr += chunk; });
  return once(child, 'close').then(([status]) => {
    assert.strictEqual(status, 0, stderr);
  });
}

(async () => {
  await run([
    '--allow-net=10.0.0.0/8,192.168.1.0/24:443',
    '--allow-net=[fd00::]/8:53,2001:db8::/32',
  ], 'has');

  const server = net.createServer((socket) => socket.end());
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const receiver = dgram.createSocket('udp4');
  receiver.on('message', common.mustCall((message) => {
    assert.strictEqual(message.toString(), 'allowed');
  }, 2));
  await new Promise((resolve) => receiver.bind(0, '127.0.0.1', resolve));

  const ports = [server.address().port, receiver.address().port];
  await run(['--allow-net=127.0.0.0/8'], 'allowed', ...ports);
  await run(['--allow-net=0.0.0.0/0'], 'allowed', ...ports);
  await run(['--allow-net=127.0.0.0/8:1', '--allow-net=10.0.0.0/8'],
            'denied', ...ports);
  await run(['--allow-net=fd00::/8'], 'denied', ...ports);

  server.close();
  receiver.close();
})().then(common.mustCall());
