'use strict';

const {
  ArrayPrototypePush,
  ObjectFreeze,
  StringPrototypeStartsWith,
} = primordials;

const permission = internalBinding('permission');
const { validateString } = require('internal/validators');
const { isUint8Array } = require('internal/util/types');
const { isURL, fileURLToPath } = require('internal/url');
const {
  codes: {
    ERR_INVALID_ARG_VALUE,
  },
} = require('internal/errors');

const kDefaultPorts = {
  '__proto__': null,
  'http:': '80',
  'https:': '443',
  'ws:': '80',
  'wss:': '443',
};

let _permission;
let _audit;
let _ffi;

function normalizeReference(scope, reference, name) {
  if (reference == null) {
    return reference;
  }

  if (isURL(reference)) {
    // Only fs.* scopes require a file: URL.
    if (StringPrototypeStartsWith(scope, 'fs')) {
      return fileURLToPath(reference);
    }
    if (scope === 'net') {
      // The host and port the URL refers to. Without a port, it is the default
      // port of the URL's scheme when there is one, and any port otherwise.
      const port = reference.port || kDefaultPorts[reference.protocol];
      return port ? `${reference.hostname}:${port}` : reference.hostname;
    }
    // Every other scope ignores the reference (BooleanPermission).
    return reference.href;
  }

  if (isUint8Array(reference)) {
    // Passed through as-is: the native binding copies the raw bytes
    // directly instead of forcing a (potentially lossy) UTF-8 string
    // conversion, since paths are not guaranteed to be valid UTF-8.
    return reference;
  }

  validateString(reference, name);
  return reference;
}

module.exports = ObjectFreeze({
  __proto__: null,
  isEnabled() {
    if (_permission === undefined) {
      const { getOptionValue } = require('internal/options');
      _permission = getOptionValue('--permission') || getOptionValue('--permission-audit');
    }
    return _permission;
  },
  isAuditMode() {
    if (_audit === undefined) {
      const { getOptionValue } = require('internal/options');
      // --permission takes precedence over --permission-audit.
      _audit = getOptionValue('--permission-audit') &&
        !getOptionValue('--permission');
    }
    return _audit;
  },
  has(scope, reference) {
    validateString(scope, 'scope');
    return permission.has(scope, normalizeReference(scope, reference, 'reference'));
  },
  drop(scope, reference) {
    validateString(scope, 'scope');
    reference = normalizeReference(scope, reference, 'reference');
    // An empty reference would otherwise drop the whole scope.
    if (reference != null && reference.length === 0) {
      throw new ERR_INVALID_ARG_VALUE('reference', reference, 'must not be empty');
    }
    permission.drop(scope, reference);
  },
  availableFlags() {
    if (_ffi === undefined) {
      const { getOptionValue } = require('internal/options');
      _ffi = getOptionValue('--experimental-ffi');
    }

    const flags = [
      '--allow-fs-read',
      '--allow-fs-write',
      '--allow-fs-vfs',
      '--allow-addons',
      '--allow-child-process',
      '--allow-env',
      '--allow-net',
      '--allow-inspector',
      '--allow-wasi',
      '--allow-worker',
      '--allow-openssl-store',
    ];

    if (_ffi) {
      ArrayPrototypePush(flags, '--allow-ffi');
    }

    return flags;
  },
});
