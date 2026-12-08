'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  b64urlEncode,
  b64urlDecode,
  toHex,
  fromHex,
  concatBytes,
  cborDecode,
  cborEncode,
  parseAuthenticatorData,
  coseToJwk,
  parseClientDataJSON,
  verifyClientData,
  verifyAssertionSignature,
  signAssertion,
  sha256,
  randomBytes,
  FLAG_USER_PRESENT,
  FLAG_USER_VERIFIED,
  FLAG_ATTESTED_CREDENTIAL,
} = require('../webauthn.js');

// ------------------------------------------------------------ base64url / hex
test('b64url round-trips arbitrary bytes, including empty input', () => {
  for (const bytes of [
    new Uint8Array([]),
    new Uint8Array([0]),
    new Uint8Array([255]),
    new Uint8Array([1, 2, 3]),
    new Uint8Array([250, 251, 252, 253]),
    randomBytes(32),
    randomBytes(33),
  ]) {
    const encoded = b64urlEncode(bytes);
    assert.match(encoded, /^[A-Za-z0-9_-]*$/);
    assert.equal(encoded.includes('='), false);
    assert.deepEqual([...b64urlDecode(encoded)], [...bytes]);
  }
});

test('b64url rejects invalid characters and bad lengths', () => {
  assert.throws(() => b64urlDecode('ab+c'), /Invalid base64url/);
  assert.throws(() => b64urlDecode('a'), /Invalid base64url length/);
  assert.throws(() => b64urlDecode('ab=c'), /Invalid base64url/);
});

test('hex round-trip', () => {
  const bytes = new Uint8Array([0, 15, 16, 255, 171]);
  assert.equal(toHex(bytes), '000f10ffab');
  assert.deepEqual([...fromHex('000f10ffab')], [...bytes]);
  assert.throws(() => fromHex('abc'), /Odd-length/);
});

// --------------------------------------------------------------------- CBOR
test('cbor decode: integers, strings, bytes, arrays, maps, booleans', () => {
  // 0x01, 0x20 (-1), 0x3863 (-100), 0x6161 ("a"), 0x43010203, 0x83010203, 0xa1616101, 0xf5
  const cases = [
    [new Uint8Array([0x01]), 1],
    [new Uint8Array([0x20]), -1],
    [new Uint8Array([0x38, 0x63]), -100],
    [new Uint8Array([0x61, 0x61]), 'a'],
    [new Uint8Array([0x43, 0x01, 0x02, 0x03]), new Uint8Array([1, 2, 3])],
    [new Uint8Array([0x83, 0x01, 0x02, 0x03]), [1, 2, 3]],
    [new Uint8Array([0xa1, 0x61, 0x61, 0x01]), new Map([['a', 1]])],
    [new Uint8Array([0xf5]), true],
    [new Uint8Array([0xf4]), false],
    [new Uint8Array([0xf6]), null],
  ];
  for (const [bytes, expected] of cases) {
    const { value, bytesRead } = cborDecode(bytes);
    assert.deepEqual(value, expected);
    assert.equal(bytesRead, bytes.length);
  }
});

test('cbor encode/decode round-trip for COSE-style maps', () => {
  const cose = new Map([
    [1, 2],
    [3, -7],
    [-1, 1],
    [-2, new Uint8Array(32).fill(0x11)],
    [-3, new Uint8Array(32).fill(0x22)],
  ]);
  const encoded = cborEncode(cose);
  const { value } = cborDecode(encoded);
  assert.deepEqual(value, cose);
});

// ------------------------------------------------- authenticatorData + COSE
function makeCoseEs256() {
  const x = new Uint8Array(32).fill(0xaa);
  const y = new Uint8Array(32).fill(0xbb);
  return new Map([[1, 2], [3, -7], [-1, 1], [-2, x], [-3, y]]);
}

function buildAuthData({ flags = 0x41, counter = 7, credentialId = new Uint8Array([9, 8, 7]), cose = makeCoseEs256() } = {}) {
  const rpIdHash = new Uint8Array(32).fill(0x5a);
  const header = new Uint8Array(37);
  header.set(rpIdHash, 0);
  header[32] = flags;
  new DataView(header.buffer).setUint32(33, counter);
  const aaguid = new Uint8Array(16).fill(0x01);
  const len = new Uint8Array([0, credentialId.length]);
  return concatBytes(header, aaguid, len, credentialId, cborEncode(cose));
}

test('parseAuthenticatorData extracts header, flags, counter and attested credential', () => {
  const authData = buildAuthData();
  const parsed = parseAuthenticatorData(authData);
  assert.equal(parsed.rpIdHashHex, '5a'.repeat(32));
  assert.equal(parsed.userPresent, true);
  assert.equal(parsed.userVerified, false);
  assert.equal(parsed.hasAttestedCredential, true);
  assert.equal(parsed.counter, 7);
  assert.equal(parsed.aaguidHex, '01'.repeat(16));
  assert.deepEqual([...parsed.credentialId], [9, 8, 7]);
  assert.ok(parsed.coseKey instanceof Map);
  assert.equal(parsed.coseKey.get(3), -7);
});

test('parseAuthenticatorData works without attested credential data', () => {
  const header = new Uint8Array(37);
  header[32] = FLAG_USER_PRESENT | FLAG_USER_VERIFIED;
  new DataView(header.buffer).setUint32(33, 42);
  const parsed = parseAuthenticatorData(header);
  assert.equal(parsed.userPresent, true);
  assert.equal(parsed.userVerified, true);
  assert.equal(parsed.hasAttestedCredential, false);
  assert.equal(parsed.counter, 42);
  assert.equal(parsed.credentialId, null);
});

test('parseAuthenticatorData rejects truncated input', () => {
  assert.throws(() => parseAuthenticatorData(new Uint8Array(10)), /too short/);
  assert.throws(() => parseAuthenticatorData(buildAuthData().slice(0, 40)), /truncated/);
});

test('coseToJwk converts ES256 and rejects wrong curve/alg', () => {
  const jwk = coseToJwk(makeCoseEs256());
  assert.equal(jwk.kty, 'EC');
  assert.equal(jwk.crv, 'P-256');
  assert.equal(jwk.x, b64urlEncode(new Uint8Array(32).fill(0xaa)));
  assert.equal(jwk.y, b64urlEncode(new Uint8Array(32).fill(0xbb)));
  assert.throws(() => coseToJwk(new Map([[1, 2], [3, -7], [-1, 2], [-2, new Uint8Array(32)], [-3, new Uint8Array(32)]])), /curve/);
  assert.throws(() => coseToJwk(new Map([[1, 99], [3, -7]])), /kty/);
});

test('coseToJwk converts RS256', () => {
  const n = new Uint8Array(256).fill(0x03);
  const e = new Uint8Array([1, 0, 1]);
  const jwk = coseToJwk(new Map([[1, 3], [3, -257], [-2, n], [-3, e]]));
  assert.equal(jwk.kty, 'RSA');
  assert.equal(jwk.e, 'AQAB');
});

// ------------------------------------------------------------ clientDataJSON
test('parseClientDataJSON and verifyClientData', () => {
  const challenge = b64urlEncode(randomBytes(32));
  const clientData = {
    type: 'webauthn.get',
    challenge,
    origin: 'https://example.test',
    crossOrigin: false,
  };
  const buf = new TextEncoder().encode(JSON.stringify(clientData));
  const parsed = parseClientDataJSON(buf);
  assert.equal(parsed.type, 'webauthn.get');
  assert.equal(verifyClientData(parsed, 'webauthn.get', challenge, 'https://example.test'), true);
  assert.throws(() => verifyClientData(parsed, 'webauthn.create', challenge, 'https://example.test'), /type/);
  assert.throws(() => verifyClientData(parsed, 'webauthn.get', 'wrongchallenge', 'https://example.test'), /challenge/);
  assert.throws(() => verifyClientData(parsed, 'webauthn.get', challenge, 'https://evil.test'), /origin/);
  assert.throws(() => parseClientDataJSON(new TextEncoder().encode('{"type":1}')), /missing/);
});

// ------------------------------------------------------- signature checking
test('verifyAssertionSignature accepts a real ES256 signature and rejects tampering', async () => {
  const keyPair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const jwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey);
  const authData = buildAuthData({ flags: 0x05, counter: 3, cose: makeCoseEs256() });
  const challenge = b64urlEncode(randomBytes(32));
  const clientDataJSON = new TextEncoder().encode(JSON.stringify({
    type: 'webauthn.get',
    challenge,
    origin: 'https://example.test',
  }));
  const signature = await signAssertion({
    privateKey: keyPair.privateKey,
    keyType: 'EC',
    alg: -7,
    authenticatorData: authData,
    clientDataJSON,
  });
  const ok = await verifyAssertionSignature({
    jwk,
    alg: -7,
    authenticatorData: authData,
    clientDataJSON,
    signature,
  });
  assert.equal(ok, true);

  const tampered = new Uint8Array(signature);
  tampered[0] ^= 0xff;
  const bad = await verifyAssertionSignature({
    jwk,
    alg: -7,
    authenticatorData: authData,
    clientDataJSON,
    signature: tampered,
  });
  assert.equal(bad, false);
});

test('sha256 matches a known vector', async () => {
  const digest = await sha256(new TextEncoder().encode('abc'));
  assert.equal(toHex(digest), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});
