'use strict';

const common = require('../common');
const { isMainThread } = require('worker_threads');

if (!isMainThread) {
  common.skip('This test only works on a main thread');
}
if (process.config.variables.node_without_node_options) {
  common.skip('missing NODE_OPTIONS support');
}

const assert = require('assert');
const { spawnSync } = require('child_process');
const fixtures = require('../common/fixtures');

const references = [undefined, '127.0.0.1:8080', '127.0.0.1:1', '10.0.0.1:1',
                    '[::1]:443', '[::1]:1', 'example.com:443',
                    'example.com:80', '192.168.5.5:53', '192.168.5.5:80'];
const check = () => [
  ...references.map((reference) => process.permission.has('net', reference)),
  process.permission.has('child'),
  process.permission.has('fs.write'),
].join();

if (process.argv[2] === 'child') {
  console.log(check());
  return;
}

if (process.argv[2] === 'parent') {
  const { status, stdout, stderr } = spawnSync(
    process.execPath, [__filename, 'child'], { encoding: 'utf8' });
  assert.strictEqual(status, 0, stderr);
  // The child process has what this process has.
  assert.strictEqual(stdout.trim(), check());
  console.log(stdout.trim());
  return;
}

function run(args, expected, env = {}) {
  const { status, stdout, stderr } = spawnSync(
    process.execPath,
    [...args, __filename, 'parent'],
    { encoding: 'utf8', env: { ...process.env, ...env } },
  );
  assert.strictEqual(status, 0, stderr);
  assert.strictEqual(stdout.trim(), expected);
}

const base = ['--permission', '--allow-fs-read=*'];
const scoped =
  'false,true,false,true,true,false,true,false,true,false,true,false';
const all = 'true,true,true,true,true,true,true,true,true,true,true,false';

// The rules are passed on to child processes.
run([
  ...base,
  '--allow-net=127.0.0.1:8080,10.0.0.1',
  '--allow-net=[::1]:443,example.com:443,192.168.0.0/16:53',
  '--allow-child-process',
], scoped);

// --allow-net does not take the argument that follows it as its value.
run([...base, '--allow-net', '--allow-child-process'], all);
run([...base, '--allow-net=*', '--allow-child-process'], all);

// From NODE_OPTIONS.
run([], scoped, {
  NODE_OPTIONS: '--permission --allow-fs-read=* --allow-child-process ' +
                '--allow-net=127.0.0.1:8080,10.0.0.1 ' +
                '--allow-net=[::1]:443,example.com:443,192.168.0.0/16:53',
});

// From a configuration file.
run([
  ...base,
  '--allow-child-process',
  `--config-file=${fixtures.path('permission', 'config-net-scope.json')}`,
], scoped);
run([
  ...base,
  '--allow-child-process',
  `--config-file=${fixtures.path('permission', 'config-net-inspector.json')}`,
], all);
