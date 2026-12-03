'use strict';

const common = require('../common');
const { isMainThread } = require('worker_threads');

if (!isMainThread) {
  common.skip('This test only works on a main thread');
}

const assert = require('assert');
const { spawn } = require('child_process');
const dgram = require('dgram');
const dns = require('dns');
const { once } = require('events');
const http = require('http');
const net = require('net');
const dnstools = require('../common/dns');

const { has, drop } = process.permission ?? {};

// Rules for host names, as process.permission.has() sees them.
if (process.argv[2] === 'has') {
  assert.strictEqual(has('net'), false);

  // A rule with a port allows that port only.
  assert.strictEqual(has('net', 'localhost:8080'), true);
  assert.strictEqual(has('net', 'localhost:8081'), false);
  assert.strictEqual(has('net', 'localhost'), false);
  assert.strictEqual(has('net', new URL('http://localhost:8080/path')), true);
  assert.strictEqual(has('net', new URL('http://localhost/')), false);

  // A rule without a port allows every port.
  assert.strictEqual(has('net', 'example.com'), true);
  assert.strictEqual(has('net', 'example.com:443'), true);
  assert.strictEqual(has('net', new URL('https://example.com/')), true);

  // Host names are compared in lower case, without the dot that ends a fully
  // qualified name.
  assert.strictEqual(has('net', 'EXAMPLE.com:443'), true);
  assert.strictEqual(has('net', 'example.com.:443'), true);
  assert.strictEqual(has('net', 'LocalHost:8080'), true);

  // Internationalized names are compared in their ASCII form.
  assert.strictEqual(has('net', 'xn--bcher-kva.example:443'), true);
  assert.strictEqual(has('net', 'bücher.example:443'), true);
  assert.strictEqual(has('net', 'BÜCHER.example:443'), true);
  assert.strictEqual(has('net', new URL('https://bücher.example/')), true);
  assert.strictEqual(has('net', 'bücher.example:80'), false);

  // A rule for a host name is not a rule for the names below or above it.
  assert.strictEqual(has('net', 'www.example.com:443'), false);
  assert.strictEqual(has('net', 'com:443'), false);
  assert.strictEqual(has('net', 'example.org:443'), false);
  assert.strictEqual(has('net', 'notexample.com:443'), false);

  // The addresses of a host name that was not resolved are not allowed.
  assert.strictEqual(has('net', '127.0.0.1:8080'), false);
  assert.strictEqual(has('net', '[::1]:8080'), false);

  // Not host names.
  assert.strictEqual(has('net', 'example.com/path'), false);
  assert.strictEqual(has('net', 'http://example.com'), false);
  assert.strictEqual(has('net', '*.example.com'), false);
  assert.strictEqual(has('net', 'example..com'), false);
  assert.strictEqual(has('net', '.example.com'), false);
  assert.strictEqual(has('net', 'exam ple.com'), false);

  drop('net', 'example.com:443');
  drop('net', 'www.example.com');
  assert.strictEqual(has('net', 'example.com:443'), true);
  drop('net', 'EXAMPLE.COM.');
  assert.strictEqual(has('net', 'example.com:443'), false);
  assert.strictEqual(has('net', 'localhost:8080'), true);
  drop('net', new URL('http://localhost:8080/'));
  assert.strictEqual(has('net', 'localhost:8080'), false);
  return;
}

// A rule for a host name allows resolving the name, and connecting to the
// addresses it resolves to.
if (process.argv[2] === 'connect') {
  const [allowedPort, deniedPort] = process.argv.slice(3).map(Number);

  net.connect(allowedPort, 'localhost')
    .on('connect', common.mustCall())
    .resume();

  http.get(`http://localhost:${allowedPort}/`, common.mustCall((res) => {
    assert.strictEqual(res.statusCode, 200);
    res.resume();
  }));

  (async () => {
    const res = await fetch(`http://LOCALHOST:${allowedPort}/`);
    assert.strictEqual(res.status, 200);
    await res.text();
    // Once resolved, the addresses of the host name are allowed, on the port
    // of the rule.
    assert.ok(has('net', `127.0.0.1:${allowedPort}`) ||
              has('net', `[::1]:${allowedPort}`));
    assert.strictEqual(has('net', `127.0.0.1:${deniedPort}`), false);
    assert.strictEqual(has('net', `[::1]:${deniedPort}`), false);
    assert.strictEqual(has('net', '127.0.0.1'), false);
  })().then(common.mustCall());

  // The name is resolved, and the connection is denied.
  net.connect({ port: deniedPort, host: 'localhost', autoSelectFamily: false })
    .on('connect', common.mustNotCall())
    .on('error', common.mustCall((err) => {
      assert.strictEqual(err.code, 'ERR_ACCESS_DENIED');
      assert.strictEqual(err.syscall, 'connect');
    }));

  // Other names are not resolved.
  net.connect(allowedPort, 'example.com')
    .on('connect', common.mustNotCall())
    .on('error', common.mustCall((err) => {
      assert.strictEqual(err.code, 'ERR_ACCESS_DENIED');
      assert.strictEqual(err.syscall, 'getaddrinfo');
    }));

  dns.lookup('localhost', common.mustSucceed());
  dns.lookup('LOCALHOST.', common.mustSucceed());
  dns.lookup('example.com', common.mustCall((err) => {
    assert.strictEqual(err.code, 'ERR_ACCESS_DENIED');
  }));
  dns.lookup('localhost.example.com', common.mustCall((err) => {
    assert.strictEqual(err.code, 'ERR_ACCESS_DENIED');
  }));
  return;
}

// Servers and UDP sockets can be bound to the addresses of a host name.
if (process.argv[2] === 'bind') {
  const [receiverPort] = process.argv.slice(3).map(Number);

  const server = net.createServer();
  server.listen(0, 'localhost', common.mustCall(() => server.close()));

  const socket = dgram.createSocket('udp4');
  socket.bind(0, 'localhost', common.mustCall(() => {
    socket.send('allowed', receiverPort, 'localhost',
                common.mustSucceed(() => socket.close()));
  }));
  return;
}

// Dropping the rule for a host name drops the addresses it resolved to.
if (process.argv[2] === 'drop') {
  dns.lookup('localhost', { all: true }, common.mustSucceed((addresses) => {
    for (const { address, family } of addresses) {
      const host = family === 6 ? `[${address}]` : address;
      assert.strictEqual(has('net', `${host}:8080`), true);
      assert.strictEqual(has('net', `${host}:8081`), false);
    }

    drop('net', 'localhost:8080');
    for (const { address, family } of addresses) {
      const host = family === 6 ? `[${address}]` : address;
      assert.strictEqual(has('net', `${host}:8080`), false);
    }
    assert.strictEqual(has('net', 'localhost:8080'), false);
    dns.lookup('localhost', common.mustCall((err) => {
      assert.strictEqual(err.code, 'ERR_ACCESS_DENIED');
    }));
  }));
  return;
}

// A rule for a host name allows DNS queries for that name.
if (process.argv[2] === 'resolve') {
  const [serverPort] = process.argv.slice(3).map(Number);
  const resolver = new dns.Resolver();
  resolver.setServers([`127.0.0.1:${serverPort}`]);

  resolver.resolve4('example.org', common.mustSucceed((addresses) => {
    assert.deepStrictEqual(addresses, ['10.11.12.13']);
    // Only the addresses that dns.lookup() resolves a name to are allowed.
    assert.strictEqual(has('net', '10.11.12.13:80'), false);
  }));
  resolver.resolve4('EXAMPLE.org.', common.mustSucceed());
  resolver.resolve4('example.com', common.mustCall((err) => {
    assert.strictEqual(err.code, 'ERR_ACCESS_DENIED');
  }));
  resolver.resolve4('www.example.org', common.mustCall((err) => {
    assert.strictEqual(err.code, 'ERR_ACCESS_DENIED');
  }));
  resolver.reverse('10.11.12.13', common.mustCall((err) => {
    assert.strictEqual(err.code, 'ERR_ACCESS_DENIED');
  }));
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

function listen(server, ...args) {
  return new Promise((resolve) => server.listen(...args, resolve));
}

(async () => {
  await run(
    ['--allow-net=localhost:8080,Example.COM', '--allow-net=bücher.example:443'],
    'has');
  await run(['--allow-net=localhost:8080'], 'drop');

  {
    const allowed = http.createServer((req, res) => res.end());
    const denied = net.createServer(common.mustNotCall());
    await listen(allowed, 0, 'localhost');
    await listen(denied, 0, 'localhost');
    await run([`--allow-net=localhost:${allowed.address().port}`],
              'connect', allowed.address().port, denied.address().port);
    allowed.closeAllConnections();
    allowed.close();
    denied.close();
  }

  {
    const receiver = dgram.createSocket('udp4');
    receiver.on('message', common.mustCall((message) => {
      assert.strictEqual(message.toString(), 'allowed');
      receiver.close();
    }));
    await new Promise((resolve) => receiver.bind(0, 'localhost', resolve));
    await run(['--allow-net=localhost'], 'bind', receiver.address().port);
  }

  {
    const server = dgram.createSocket('udp4');
    server.on('message', common.mustCallAtLeast((msg, { address, port }) => {
      const parsed = dnstools.parseDNSPacket(msg);
      const domain = parsed.questions[0].domain;
      assert.strictEqual(domain.toLowerCase(), 'example.org');
      server.send(dnstools.writeDNSPacket({
        id: parsed.id,
        questions: parsed.questions,
        answers: [{ type: 'A', address: '10.11.12.13', ttl: 123, domain }],
      }), port, address);
    }, 2));
    await new Promise((resolve) => server.bind(0, '127.0.0.1', resolve));
    await run(['--allow-net=example.org'], 'resolve', server.address().port);
    server.close();
  }
})().then(common.mustCall());
