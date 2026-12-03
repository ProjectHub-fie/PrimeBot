#!/usr/bin/env node
/**
 * Generate an Integration Hub master key.
 *
 * Prints a 64-character hex string suitable for INTEGRATION_ENCRYPTION_KEY.
 * Never write the output to a committed file, a log, or chat — put it straight
 * into the deployment's environment variables. Rotating the key makes existing
 * stored credentials undecryptable (they must be re-entered).
 */
const crypto = require('crypto');

const key = crypto.randomBytes(32).toString('hex');
console.log(key);
