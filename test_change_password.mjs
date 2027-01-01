import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { rotatePasswordState } from './change-password.mjs';

const testSalt = crypto.randomBytes(16).toString('hex');
const sampleState = {
  ownerPasswordSalt: testSalt,
  ownerPasswordHash: crypto.scryptSync('OldPass1234', testSalt, 32).toString('hex'),
  ownerPasswordPlainHint: 'OldPass1234',
  clients: {
    c_self: { client_id: 'c_self', client_name: 'SelfTest' },
    c_google: { client_id: 'c_google', client_name: 'Google' },
  },
  tokens: {
    tok_self: { client_id: 'c_self', scope: 'mcp:tools' },
    tok_google: { client_id: 'c_google', scope: 'mcp:tools' },
  },
  refreshTokens: {
    ref_self: { client_id: 'c_self', scope: 'mcp:tools' },
    ref_google: { client_id: 'c_google', scope: 'mcp:tools' },
  },
};

// 1. Reject short/empty passwords
assert.throws(() => rotatePasswordState(structuredClone(sampleState), ''), /at least 8/i);
assert.throws(() => rotatePasswordState(structuredClone(sampleState), 'short7'), /at least 8/i);

// 2. Rotate password, remove plain hint, prune SelfTest, preserve Google
const next = rotatePasswordState(structuredClone(sampleState), 'NewSuperSecret!2026', { pruneSelfTest: true });

assert.notEqual(next.ownerPasswordSalt, sampleState.ownerPasswordSalt);
assert.equal(next.ownerPasswordSalt.length, 32);
assert.equal('ownerPasswordPlainHint' in next, false);

const checkNew = crypto.scryptSync('NewSuperSecret!2026', next.ownerPasswordSalt, 32).toString('hex');
const checkOld = crypto.scryptSync('OldPass1234', next.ownerPasswordSalt, 32).toString('hex');
assert.equal(next.ownerPasswordHash, checkNew);
assert.notEqual(next.ownerPasswordHash, checkOld);

assert.deepEqual(Object.keys(next.clients), ['c_google']);
assert.deepEqual(Object.keys(next.tokens), ['tok_google']);
assert.deepEqual(Object.keys(next.refreshTokens), ['ref_google']);

console.log(JSON.stringify({ PASS: true, tests: 2 }));
