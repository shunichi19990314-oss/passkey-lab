// passkey-lab — pure WebAuthn helpers (no DOM, no browser APIs).
// Usable in the browser (window) and in Node (globalThis) for tests.
// Covers: base64url, a minimal CBOR decoder (enough for COSE keys and
// attestation objects), authenticatorData parsing, COSE -> JWK conversion,
// clientDataJSON checks, and signature verification via WebCrypto.

'use strict';

// ---------------------------------------------------------------- base64url
const B64URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

function b64urlEncode(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let out = '';
  for (let i = 0; i < u8.length; i += 3) {
    const b0 = u8[i];
    const b1 = i + 1 < u8.length ? u8[i + 1] : 0;
    const b2 = i + 2 < u8.length ? u8[i + 2] : 0;
    out += B64URL_ALPHABET[b0 >> 2];
    out += B64URL_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)];
    if (i + 1 < u8.length) out += B64URL_ALPHABET[((b1 & 0x0f) << 2) | (b2 >> 6)];
    if (i + 2 < u8.length) out += B64URL_ALPHABET[b2 & 0x3f];
  }
  return out;
}

function b64urlDecode(str) {
  if (typeof str !== 'string') throw new TypeError('b64urlDecode expects a string');
  const clean = str.replace(/=+$/, '');
  if (!/^[A-Za-z0-9_-]*$/.test(clean)) throw new Error('Invalid base64url characters');
  if (clean.length % 4 === 1) throw new Error('Invalid base64url length');
  const table = {};
  for (let i = 0; i < B64URL_ALPHABET.length; i++) table[B64URL_ALPHABET[i]] = i;
  const bytes = [];
  for (let i = 0; i < clean.length; i += 4) {
    const c0 = table[clean[i]];
    const c1 = table[clean[i + 1]];
    const c2 = i + 2 < clean.length ? table[clean[i + 2]] : 0;
    const c3 = i + 3 < clean.length ? table[clean[i + 3]] : 0;
    bytes.push((c0 << 2) | (c1 >> 4));
    if (i + 2 < clean.length) bytes.push(((c1 & 0x0f) << 4) | (c2 >> 2));
    if (i + 3 < clean.length) bytes.push(((c2 & 0x03) << 6) | c3);
  }
  return new Uint8Array(bytes);
}

function toHex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function fromHex(hex) {
  if (hex.length % 2 !== 0) throw new Error('Odd-length hex string');
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function concatBytes(...parts) {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function utf8Encode(str) {
  return new TextEncoder().encode(str);
}

function utf8Decode(bytes) {
  return new TextDecoder().decode(bytes);
}

// --------------------------------------------------------------------- CBOR
// Minimal CBOR decoder: unsigned/negative ints, byte/text strings, arrays,
// maps, bool/null/undefined, float16/32/64, and tags (tag payload returned).
// Enough to decode COSE public keys and attestation objects.

function cborDecode(bytes, offset = 0) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let pos = offset;

  function readUint(ai) {
    if (ai < 24) return ai;
    if (ai === 24) return view.getUint8(pos++);
    if (ai === 25) {
      const v = view.getUint16(pos);
      pos += 2;
      return v;
    }
    if (ai === 26) {
      const v = view.getUint32(pos);
      pos += 4;
      return v;
    }
    if (ai === 27) {
      const v = view.getBigUint64(pos);
      pos += 8;
      return Number(v);
    }
    throw new Error(`Unsupported CBOR additional info ${ai}`);
  }

  function decodeOne() {
    const initial = view.getUint8(pos++);
    const major = initial >> 5;
    const ai = initial & 0x1f;
    switch (major) {
      case 0:
        return readUint(ai);
      case 1:
        return -1 - readUint(ai);
      case 2: {
        const len = readUint(ai);
        const slice = bytes.slice(pos, pos + len);
        pos += len;
        return slice;
      }
      case 3: {
        const len = readUint(ai);
        const slice = bytes.slice(pos, pos + len);
        pos += len;
        return utf8Decode(slice);
      }
      case 4: {
        const len = readUint(ai);
        const arr = [];
        for (let i = 0; i < len; i++) arr.push(decodeOne());
        return arr;
      }
      case 5: {
        const len = readUint(ai);
        const map = new Map();
        for (let i = 0; i < len; i++) {
          const k = decodeOne();
          const v = decodeOne();
          map.set(k, v);
        }
        return map;
      }
      case 6: {
        const tag = readUint(ai);
        const value = decodeOne();
        return { tag, value };
      }
      case 7: {
        if (ai === 20) return false;
        if (ai === 21) return true;
        if (ai === 22) return null;
        if (ai === 23) return undefined;
        if (ai === 25) {
          const bits = view.getUint16(pos);
          pos += 2;
          const sign = bits & 0x8000 ? -1 : 1;
          const exp = (bits >> 10) & 0x1f;
          const mant = bits & 0x3ff;
          if (exp === 0) return sign * mant * 2 ** -24;
          if (exp === 31) return mant === 0 ? sign * Infinity : NaN;
          return sign * (1 + mant / 1024) * 2 ** (exp - 15);
        }
        if (ai === 26) {
          const v = view.getFloat32(pos);
          pos += 4;
          return v;
        }
        if (ai === 27) {
          const v = view.getFloat64(pos);
          pos += 8;
          return v;
        }
        throw new Error(`Unsupported CBOR simple value ai=${ai}`);
      }
      default:
        throw new Error(`Unknown CBOR major type ${major}`);
    }
  }

  const value = decodeOne();
  return { value, bytesRead: pos - offset };
}

// Minimal CBOR encoder (for building synthetic attestation objects in the
// virtual authenticator and in tests). Supports the types we emit.
function cborEncode(value) {
  const chunks = [];
  function head(major, n) {
    const mt = major << 5;
    if (n < 24) chunks.push(new Uint8Array([mt | n]));
    else if (n < 256) chunks.push(new Uint8Array([mt | 24, n]));
    else if (n < 65536) chunks.push(new Uint8Array([mt | 25, n >> 8, n & 0xff]));
    else chunks.push(new Uint8Array([mt | 26, (n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]));
  }
  function encode(v) {
    if (typeof v === 'number' && Number.isInteger(v) && v >= 0) return head(0, v);
    if (typeof v === 'number' && Number.isInteger(v) && v < 0) return head(1, -1 - v);
    if (v instanceof Uint8Array) {
      head(2, v.length);
      chunks.push(v);
      return;
    }
    if (typeof v === 'string') {
      const b = utf8Encode(v);
      head(3, b.length);
      chunks.push(b);
      return;
    }
    if (Array.isArray(v)) {
      head(4, v.length);
      v.forEach(encode);
      return;
    }
    if (v instanceof Map) {
      head(5, v.size);
      for (const [k, val] of v) {
        encode(k);
        encode(val);
      }
      return;
    }
    if (v === false) return chunks.push(new Uint8Array([0xf4]));
    if (v === true) return chunks.push(new Uint8Array([0xf5]));
    if (v === null) return chunks.push(new Uint8Array([0xf6]));
    throw new Error(`cborEncode: unsupported value ${typeof v}`);
  }
  encode(value);
  return concatBytes(...chunks);
}

// ------------------------------------------------------- authenticator data
const FLAG_USER_PRESENT = 0x01;
const FLAG_USER_VERIFIED = 0x04;
const FLAG_ATTESTED_CREDENTIAL = 0x40;
const FLAG_EXTENSION_DATA = 0x80;

function parseAuthenticatorData(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  if (bytes.length < 37) throw new Error('authenticatorData too short (min 37 bytes)');
  const rpIdHash = bytes.slice(0, 32);
  const flags = bytes[32];
  const counter = new DataView(bytes.buffer, bytes.byteOffset + 33, 4).getUint32(0);
  const result = {
    rpIdHash,
    rpIdHashHex: toHex(rpIdHash),
    flags,
    userPresent: !!(flags & FLAG_USER_PRESENT),
    userVerified: !!(flags & FLAG_USER_VERIFIED),
    hasAttestedCredential: !!(flags & FLAG_ATTESTED_CREDENTIAL),
    hasExtensionData: !!(flags & FLAG_EXTENSION_DATA),
    counter,
    aaguid: null,
    credentialId: null,
    coseKey: null,
  };
  if (result.hasAttestedCredential) {
    let pos = 37;
    if (bytes.length < pos + 18) throw new Error('authenticatorData truncated in attested credential data');
    result.aaguid = bytes.slice(pos, pos + 16);
    result.aaguidHex = toHex(result.aaguid);
    pos += 16;
    const credIdLen = new DataView(bytes.buffer, bytes.byteOffset + pos, 2).getUint16(0);
    pos += 2;
    if (bytes.length < pos + credIdLen) throw new Error('authenticatorData truncated in credential ID');
    result.credentialId = bytes.slice(pos, pos + credIdLen);
    pos += credIdLen;
    const { value } = cborDecode(bytes, pos);
    if (!(value instanceof Map)) throw new Error('COSE public key is not a CBOR map');
    result.coseKey = value;
  }
  return result;
}

// COSE key parameters (RFC 8152):
//   1 = kty, 3 = alg, -1 = crv, -2 = x, -3 = y (EC2) / n (RSA), -4 = d, -5 = e (RSA)
function coseToJwk(cose) {
  if (!(cose instanceof Map)) throw new Error('COSE key must be a Map');
  const kty = cose.get(1);
  const alg = cose.get(3);
  const crv = cose.get(-1);
  if (kty === 2) {
    // EC2
    if (alg !== -7) throw new Error(`Unsupported EC2 alg ${alg} (only ES256 / -7)`);
    if (crv !== 1) throw new Error(`Unsupported EC2 curve ${crv} (only P-256 / 1)`);
    const x = cose.get(-2);
    const y = cose.get(-3);
    if (!(x instanceof Uint8Array) || x.length !== 32) throw new Error('EC2 x coordinate must be 32 bytes');
    if (!(y instanceof Uint8Array) || y.length !== 32) throw new Error('EC2 y coordinate must be 32 bytes');
    return { kty: 'EC', crv: 'P-256', x: b64urlEncode(x), y: b64urlEncode(y), ext: true };
  }
  if (kty === 3) {
    // RSA
    if (alg !== -257) throw new Error(`Unsupported RSA alg ${alg} (only RS256 / -257)`);
    const n = cose.get(-2);
    const e = cose.get(-3);
    if (!(n instanceof Uint8Array) || !(e instanceof Uint8Array)) {
      throw new Error('RSA n/e must be byte strings');
    }
    return { kty: 'RSA', n: b64urlEncode(n), e: b64urlEncode(e), ext: true };
  }
  if (kty === 1) {
    // OKP (e.g. Ed25519)
    if (alg !== -8) throw new Error(`Unsupported OKP alg ${alg} (only EdDSA / -8)`);
    if (crv !== 6) throw new Error(`Unsupported OKP curve ${crv} (only Ed25519 / 6)`);
    const x = cose.get(-2);
    if (!(x instanceof Uint8Array) || x.length !== 32) throw new Error('OKP x must be 32 bytes');
    return { kty: 'OKP', crv: 'Ed25519', x: b64urlEncode(x), ext: true };
  }
  throw new Error(`Unsupported COSE kty ${kty}`);
}

function algName(alg) {
  return { '-7': 'ES256', '-257': 'RS256', '-8': 'EdDSA', '-35': 'ES384', '-36': 'ES512' }[String(alg)] || `alg ${alg}`;
}

function jwkToVerifyParams(jwk, alg) {
  if (jwk.kty === 'EC') {
    return {
      importParams: { name: 'ECDSA', namedCurve: jwk.crv },
      verifyParams: { name: 'ECDSA', hash: { name: 'SHA-256' } },
    };
  }
  if (jwk.kty === 'RSA') {
    return {
      importParams: { name: 'RSASSA-PKCS1-v1_5', hash: { name: 'SHA-256' } },
      verifyParams: { name: 'RSASSA-PKCS1-v1_5' },
    };
  }
  if (jwk.kty === 'OKP') {
    return {
      importParams: { name: 'Ed25519' },
      verifyParams: { name: 'Ed25519' },
    };
  }
  throw new Error(`Unsupported JWK kty ${jwk.kty}`);
}

// ------------------------------------------------------------ clientDataJSON
function parseClientDataJSON(buf) {
  const json = JSON.parse(utf8Decode(buf instanceof Uint8Array ? buf : new Uint8Array(buf)));
  if (typeof json.type !== 'string' || typeof json.challenge !== 'string' || typeof json.origin !== 'string') {
    throw new Error('clientDataJSON missing type/challenge/origin');
  }
  return json;
}

function verifyClientData(clientData, expectedType, expectedChallengeB64url, expectedOrigin) {
  if (clientData.type !== expectedType) {
    throw new Error(`clientData type is "${clientData.type}", expected "${expectedType}"`);
  }
  if (clientData.challenge !== expectedChallengeB64url) {
    throw new Error('clientData challenge does not match the issued challenge');
  }
  if (expectedOrigin && clientData.origin !== expectedOrigin) {
    throw new Error(`clientData origin is "${clientData.origin}", expected "${expectedOrigin}"`);
  }
  return true;
}

// ------------------------------------------------------- signature checking
async function sha256(bytes) {
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return new Uint8Array(digest);
}

// Verify an assertion signature: signature over authenticatorData || SHA-256(clientDataJSON).
async function verifyAssertionSignature({ jwk, alg, authenticatorData, clientDataJSON, signature }) {
  const { importParams, verifyParams } = jwkToVerifyParams(jwk, alg);
  const key = await crypto.subtle.importKey('jwk', jwk, importParams, false, ['verify']);
  const clientHash = await sha256(clientDataJSON);
  const signed = concatBytes(authenticatorData, clientHash);
  return crypto.subtle.verify(verifyParams, key, signature, signed);
}

// Build a signed assertion (used by the virtual authenticator and tests).
async function signAssertion({ privateKey, keyType, alg, authenticatorData, clientDataJSON }) {
  const clientHash = await sha256(clientDataJSON);
  const signed = concatBytes(authenticatorData, clientHash);
  const params = jwkToVerifyParams({ kty: keyType }, alg).verifyParams;
  const signature = await crypto.subtle.sign(params, privateKey, signed);
  return new Uint8Array(signature);
}

function randomBytes(length) {
  const buf = new Uint8Array(length);
  crypto.getRandomValues(buf);
  return buf;
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    b64urlEncode,
  b64urlDecode,
  toHex,
  fromHex,
  concatBytes,
  utf8Encode,
  utf8Decode,
  cborDecode,
  cborEncode,
  parseAuthenticatorData,
  coseToJwk,
  algName,
  parseClientDataJSON,
  verifyClientData,
  verifyAssertionSignature,
  signAssertion,
  sha256,
  randomBytes,
  FLAG_USER_PRESENT,
  FLAG_USER_VERIFIED,
  FLAG_ATTESTED_CREDENTIAL,
  FLAG_EXTENSION_DATA,
  };
}
