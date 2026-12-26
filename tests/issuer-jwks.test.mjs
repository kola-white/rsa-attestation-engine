import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createPublicKey, createHash } from 'node:crypto';

const expected = ['issuer-prod-2026-10', 'issuer-prod-2026-12', 'issuer-prod-2026-12-23'];
test('compatibility JWKS preserves predecessor keys and matches registered successor', () => {
  const { keys } = JSON.parse(readFileSync('trust/jwks.json'));
  assert.deepEqual(keys.map(k => k.kid), expected);
  for (const jwk of keys) {
    const pem = createPublicKey(readFileSync(`keys/public/${jwk.kid}.pub.pem`));
    const { kty, n, e } = pem.export({ format: 'jwk' });
    assert.deepEqual(jwk, { kty, n, e, alg: 'RS256', use: 'sig', kid: jwk.kid });
    if (jwk.kid === 'issuer-prod-2026-12-23') {
      assert.equal(createHash('sha256').update(pem.export({ type: 'spki', format: 'der' })).digest('hex'),
        '229106c993b53edce1fb8caddd592ed8c0c2f1aa1386ae499c761d93e9c18194');
    }
  }
});
