'use strict';

const common = require('../common');
const { isMainThread } = require('worker_threads');

if (!isMainThread) {
  common.skip('This test only works on a main thread');
}

const assert = require('assert');
const { spawnSync } = require('child_process');
const fixtures = require('../common/fixtures');

function run(args, env) {
  const { status, stdout, stderr } = spawnSync(
    process.execPath,
    ['--permission', '--allow-fs-read=*', ...args],
    { encoding: 'utf8', env: { ...process.env, ...env } },
  );
  return { status, stdout: stdout.trim(), stderr };
}

const print = (...references) => [
  '-p',
  `[${references.map((r) => JSON.stringify(r) ?? 'undefined')}]
     .map((r) => process.permission.has('net', r)).join()`,
];

// Without a value, --allow-net allows everything, and it does not consume the
// argument that follows it.
{
  const { status, stdout, stderr } = run(
    ['--allow-net', ...print(undefined, '127.0.0.1:80', 'example.com')]);
  assert.strictEqual(status, 0, stderr);
  assert.strictEqual(stdout, 'true,true,true');
}

// Host names and IP addresses can be mixed.
{
  const { status, stdout, stderr } = run([
    '--allow-net=example.com:443,127.0.0.1',
    '--allow-net=LOCALHOST',
    ...print(undefined, 'example.com:443', 'example.com:80', '127.0.0.1:1',
             'localhost:1', 'example.org:443'),
  ]);
  assert.strictEqual(status, 0, stderr);
  assert.strictEqual(stdout, 'false,true,false,true,true,false');
}

{
  const { status, stdout, stderr } = run(
    ['--allow-net', fixtures.path('permission', 'hello-world.js')]);
  assert.strictEqual(status, 0, stderr);
  assert.strictEqual(stdout, 'Hello world');
}

{
  const { status, stdout, stderr } = run(
    ['--allow-net=*', ...print(undefined, '127.0.0.1:80')]);
  assert.strictEqual(status, 0, stderr);
  assert.strictEqual(stdout, 'true,true');
}

// Rules can be separated by commas, and the flag can be repeated.
{
  const { status, stdout, stderr } = run([
    '--allow-net=127.0.0.1:8080,10.0.0.1',
    '--allow-net=[::1]:443',
    ...print(undefined, '127.0.0.1:8080', '127.0.0.1:8081', '10.0.0.1:1',
             '[::1]:443', '[::1]:80', '192.168.0.1:80'),
  ]);
  assert.strictEqual(status, 0, stderr);
  assert.strictEqual(stdout, 'false,true,false,true,true,false,false');
}

// Ranges of IP addresses
{
  const { status, stdout, stderr } = run([
    '--allow-net=10.0.0.0/8,192.168.1.0/24:443',
    '--allow-net=[fd00::]/8:53,2001:db8::/32',
    ...print(undefined, '10.1.2.3:80', '11.1.2.3:80', '192.168.1.9:443',
             '192.168.1.9:80', '[fd12::1]:53', '[fd12::1]:80',
             '[2001:db8::9]:80', '[2001:db9::9]:80'),
  ]);
  assert.strictEqual(status, 0, stderr);
  assert.strictEqual(stdout, 'false,true,false,true,false,true,false,true,false');
}

// A rule next to `*` does not narrow it.
{
  const { status, stdout, stderr } = run(
    ['--allow-net=127.0.0.1:8080,*', ...print(undefined, '10.0.0.1:1')]);
  assert.strictEqual(status, 0, stderr);
  assert.strictEqual(stdout, 'true,true');
}

// --no-allow-net discards what came before it.
{
  const { status, stdout, stderr } = run([
    '--allow-net', '--allow-net=10.0.0.1', '--no-allow-net',
    '--allow-net=127.0.0.1',
    ...print(undefined, '10.0.0.1:80', '127.0.0.1:80'),
  ]);
  assert.strictEqual(status, 0, stderr);
  assert.strictEqual(stdout, 'false,false,true');
}

// NODE_OPTIONS
{
  const { status, stdout, stderr } = run(
    print(undefined, '127.0.0.1:8080', '127.0.0.1:1'),
    { NODE_OPTIONS: '--allow-net=127.0.0.1:8080' });
  assert.strictEqual(status, 0, stderr);
  assert.strictEqual(stdout, 'false,true,false');
}

// Invalid rules are rejected at startup.
for (const value of [
  '*.example.com',
  'http://example.com',
  'example.com:https',
  'example..com',
  '127.1',
  '127.0.0.1:port',
  '127.0.0.1:65536',
  '127.0.0.1/33',
  'example.com/24',
  '127.0.0.1,not/valid',
  '[::1',
  '[localhost]:80',
]) {
  const { status, stderr } = run([`--allow-net=${value}`, '-p', '1']);
  assert.strictEqual(status, 9, value);
  assert.match(stderr, /--allow-net must be '\*', or IP addresses/);
}

{
  const { status, stderr } = run(['--allow-net=', '-p', '1']);
  assert.strictEqual(status, 9);
  assert.match(stderr, /--allow-net= requires an argument/);
}

// --allow-net requires --permission.
{
  const { status, stderr } = spawnSync(
    process.execPath, ['--allow-net=127.0.0.1', '-p', '1'],
    { encoding: 'utf8' });
  assert.strictEqual(status, 1);
  assert.match(stderr, /ERR_MISSING_OPTION/);
}
