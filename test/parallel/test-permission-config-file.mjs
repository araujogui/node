import { spawnPromisified } from '../common/index.mjs';
import * as fixtures from '../common/fixtures.mjs';
import assert from 'node:assert';
import { describe, it } from 'node:test';

describe('Permission model config file support', () => {
  it('should load filesystem read/write permissions from config file', async () => {
    const readWriteConfigPath = fixtures.path('permission/config-fs-read-write.json');
    const readOnlyConfigPath = fixtures.path('permission/config-fs-read-only.json');
    const readTestPath = fixtures.path('permission/fs-read-test.js');
    const writeTestPath = fixtures.path('permission/fs-write-test.js');

    {
      const result = await spawnPromisified(process.execPath, [
        '--permission',
        `--config-file=${readOnlyConfigPath}`,
        readTestPath,
      ]);
      assert.strictEqual(result.code, 0);
    }

    {
      const result = await spawnPromisified(process.execPath, [
        '--permission',
        `--config-file=${readWriteConfigPath}`,
        writeTestPath,
      ]);
      assert.strictEqual(result.code, 0);
    }

    {
      const result = await spawnPromisified(process.execPath, [
        '--permission',
        `--config-file=${readOnlyConfigPath}`,
        writeTestPath,
      ]);
      assert.strictEqual(result.code, 1);
      assert.match(result.stderr, /Access to this API has been restricted\. Use --allow-fs-write to manage permissions/);
    }
  });

  it('should load child process and worker permissions from config file', async () => {
    const configPath = fixtures.path('permission/config-child-worker.json');
    const readOnlyConfigPath = fixtures.path('permission/config-fs-read-only.json');
    const childTestPath = fixtures.path('permission/child-process-test.js');

    {
      const result = await spawnPromisified(process.execPath, [
        '--permission',
        `--config-file=${configPath}`,
        childTestPath,
      ]);
      assert.strictEqual(result.code, 0);
    }

    {
      const result = await spawnPromisified(process.execPath, [
        '--permission',
        `--config-file=${readOnlyConfigPath}`,
        childTestPath,
      ]);
      assert.strictEqual(result.code, 1, result.stderr);
      assert.match(result.stderr, /Access to this API has been restricted\. Use --allow-child-process to manage permissions/);
    }
  });

  it('should propagate config file permissions to child processes', {
    skip: process.config.variables.node_without_node_options && 'missing NODE_OPTIONS support',
  }, async () => {
    const childTestPath = fixtures.path('permission/child-process-inherit-test.js');
    const expected = JSON.stringify(['object', true, false, true, true]);

    // --permission set in the config file
    {
      const configPath = fixtures.path('permission/config-child-inherit.json');
      const result = await spawnPromisified(process.execPath, [
        `--config-file=${configPath}`,
        childTestPath,
      ]);
      assert.strictEqual(result.code, 0, result.stderr);
      const child = JSON.parse(result.stdout);
      assert.strictEqual(child.status, 0, child.stderr);
      assert.strictEqual(child.stdout, expected);
    }

    // --permission set in the command line
    {
      const configPath = fixtures.path('permission/config-child-inherit-allow-only.json');
      const result = await spawnPromisified(process.execPath, [
        '--permission',
        `--config-file=${configPath}`,
        childTestPath,
      ]);
      assert.strictEqual(result.code, 0, result.stderr);
      const child = JSON.parse(result.stdout);
      assert.strictEqual(child.status, 0, child.stderr);
      assert.strictEqual(child.stdout, expected);
    }
  });

  it('should load network and inspector permissions from config file', async () => {
    const configPath = fixtures.path('permission/config-net-inspector.json');
    const readOnlyConfigPath = fixtures.path('permission/config-fs-read-only.json');

    {
      const result = await spawnPromisified(process.execPath, [
        '--permission',
        `--config-file=${configPath}`,
        '-p',
        'process.permission.has("net") && process.permission.has("inspector")',
      ]);
      assert.match(result.stdout, /true/);
      assert.strictEqual(result.code, 0);
    }

    {
      const result = await spawnPromisified(process.execPath, [
        '--permission',
        `--config-file=${readOnlyConfigPath}`,
        '-p',
        'process.permission.has("net") + process.permission.has("inspector")',
      ]);
      assert.match(result.stdout, /0/);
      assert.strictEqual(result.code, 0);
    }
  });

  it('should load network rules from config file', async () => {
    const has = (...references) => [
      '-p',
      `[${references.map((r) => JSON.stringify(r) ?? 'undefined')}]
         .map((r) => process.permission.has('net', r)).join()`,
    ];
    const run = (config, ...args) => spawnPromisified(process.execPath, [
      '--permission',
      `--config-file=${fixtures.path('permission', config)}`,
      ...args,
    ]);

    // An array of rules
    {
      const result = await run(
        'config-net-scope.json',
        ...has(undefined, '127.0.0.1:8080', '127.0.0.1:1', '10.0.0.1:1', '[::1]:443', '[::1]:1',
               'example.com:443', 'example.com:80', '192.168.5.5:53', '192.168.5.5:80'));
      assert.strictEqual(result.stdout.trim(), 'false,true,false,true,true,false,true,false,true,false');
      assert.strictEqual(result.code, 0, result.stderr);
    }

    // A single rule
    {
      const result = await run(
        'config-net-scope-string.json',
        ...has(undefined, '127.0.0.1:8080', '127.0.0.1:1'));
      assert.strictEqual(result.stdout.trim(), 'false,true,false');
      assert.strictEqual(result.code, 0, result.stderr);
    }

    // `true` allows everything
    {
      const result = await run(
        'config-net-inspector.json',
        ...has(undefined, '127.0.0.1:8080', 'example.com'));
      assert.strictEqual(result.stdout.trim(), 'true,true,true');
      assert.strictEqual(result.code, 0, result.stderr);
    }

    // `false` allows nothing
    {
      const result = await run(
        'config-net-false.json',
        ...has(undefined, '127.0.0.1:8080'));
      assert.strictEqual(result.stdout.trim(), 'false,false');
      assert.strictEqual(result.code, 0, result.stderr);
    }

    // The command line adds to the config file
    {
      const result = await run(
        'config-net-scope-string.json',
        '--allow-net=10.0.0.1',
        ...has(undefined, '127.0.0.1:8080', '10.0.0.1:1', '10.0.0.2:1'));
      assert.strictEqual(result.stdout.trim(), 'false,true,true,false');
      assert.strictEqual(result.code, 0, result.stderr);
    }

    // Invalid rules
    {
      const result = await run('config-net-invalid.json', '-p', '1');
      assert.match(result.stderr, /--allow-net must be '\*', or IP addresses/);
      assert.strictEqual(result.code, 9);
    }

    // Invalid type
    {
      const result = await run('config-net-number.json', '-p', '1');
      assert.match(result.stderr, /Invalid value for --allow-net/);
      assert.strictEqual(result.code, 9);
    }
  });

  it('should load addons and wasi permissions from config file', async () => {
    const configPath = fixtures.path('permission/config-addons-wasi.json');

    const result = await spawnPromisified(process.execPath, [
      '--permission',
      `--config-file=${configPath}`,
      '--allow-fs-read=*',
      '-p',
      'process.permission.has("addon") && process.permission.has("wasi")',
    ]);
    assert.match(result.stdout, /true/);
    assert.strictEqual(result.code, 0);
  });

  it('should combine config file permissions with CLI flags', async () => {
    const configPath = fixtures.path('permission/config-fs-read-only.json');

    const result = await spawnPromisified(process.execPath, [
      '--permission',
      `--config-file=${configPath}`,
      '--allow-child-process',
      '--allow-fs-write=*',
      '-p',
      'process.permission.has("child") && process.permission.has("fs.read") && process.permission.has("fs.write")',
    ]);
    assert.match(result.stdout, /true/);
    assert.strictEqual(result.code, 0);
  });
});
