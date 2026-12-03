// Flags: --permission --allow-fs-read=* --allow-net=127.0.0.1
'use strict';

const common = require('../common');
const { isMainThread } = require('worker_threads');

if (!isMainThread) {
  common.skip('This test only works on a main thread');
}

const assert = require('assert');
const dns = require('dns');
const fs = require('fs');
const net = require('net');

// Rules for IP addresses do not allow anything that is not an IP address:
// neither name resolution, nor pipes.

dns.lookup('localhost', common.mustCall((err) => {
  assert.strictEqual(err.code, 'ERR_ACCESS_DENIED');
}));

dns.resolve4('localhost', common.mustCall((err) => {
  assert.strictEqual(err.code, 'ERR_ACCESS_DENIED');
}));

dns.reverse('10.9.9.9', common.mustCall((err) => {
  assert.strictEqual(err.code, 'ERR_ACCESS_DENIED');
}));

dns.lookupService('10.9.9.9', 22, common.mustCall((err) => {
  assert.strictEqual(err.code, 'ERR_ACCESS_DENIED');
}));

// An IP address is not resolved.
dns.lookup('127.0.0.1', common.mustSucceed((address) => {
  assert.strictEqual(address, '127.0.0.1');
}));

{
  const path = common.isWindows ?
    `\\\\.\\pipe\\node-test-${process.pid}-scope` :
    `/tmp/node-test-${process.pid}-scope.sock`;

  net.connect({ path })
    .on('connect', common.mustNotCall())
    .on('error', common.mustCall((err) => {
      assert.strictEqual(err.code, 'ERR_ACCESS_DENIED');
    }));

  assert.throws(() => net.createServer().listen(path), {
    code: 'ERR_ACCESS_DENIED',
    permission: 'Net',
    resource: path,
  });
  if (!common.isWindows) {
    assert.strictEqual(fs.existsSync(path), false);
  }
}

// A pipe is not allowed because its name is an IP address that is.
net.connect({ path: '127.0.0.1' })
  .on('connect', common.mustNotCall())
  .on('error', common.mustCall((err) => {
    assert.strictEqual(err.code, 'ERR_ACCESS_DENIED');
  }));
