// passkey-lab — browser app.
// Real WebAuthn ceremonies (navigator.credentials) plus a built-in
// "virtual authenticator" that runs the exact same code paths in-page,
// so the demo works on any browser, even without a platform authenticator.
// All verification (challenge, origin, rpIdHash, signature) is done here
// with WebCrypto — nothing leaves the browser.

'use strict';

/* global b64urlEncode, b64urlDecode, toHex, concatBytes, cborDecode,
   cborEncode, parseAuthenticatorData, coseToJwk, algName, parseClientDataJSON,
   verifyClientData, verifyAssertionSignature, signAssertion, sha256,
   randomBytes, FLAG_USER_PRESENT, FLAG_USER_VERIFIED, FLAG_ATTESTED_CREDENTIAL */

const STORE_KEY = 'passkey-lab:v1';
const VIRTUAL_AAGUID = new Uint8Array([0x50, 0x4c, 0x41, 0x42, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]); // "PLAB"

// --------------------------------------------------------------------- i18n
const I18N = {
  en: {
    subtitle: 'Register a passkey, authenticate with it, and verify the signature locally — no server, no backend.',
    support: 'Browser support',
    register: '1 · Register a passkey',
    authenticate: '2 · Authenticate',
    credentials: 'Registered credentials',
    log: 'Event log',
    username: 'Username',
    displayName: 'Display name',
    algorithm: 'Algorithm',
    useVirtual: 'Use virtual authenticator (simulator)',
    useVirtualHint: 'Runs the ceremony in-page with a WebCrypto key pair. Use this when no platform authenticator is available.',
    registerBtn: 'Register passkey',
    authBtn: 'Authenticate',
    authSelectHint: 'Pick a credential, then authenticate. The signature is verified here with WebCrypto.',
    noCreds: 'No credentials yet. Register one above — or try the virtual authenticator.',
    counter: 'Counter',
    created: 'Created',
    source: 'Source',
    actions: 'Actions',
    delete: 'Delete',
    export: 'Export JSON',
    clearLog: 'Clear log',
    verified: 'Signature verified',
    failed: 'Verification failed',
    ready: 'Ready.',
    needSecure: 'WebAuthn needs a secure context (https or localhost). This page is not one, so real ceremonies are disabled — the virtual authenticator still works.',
    noWebAuthn: 'This browser has no WebAuthn support. The virtual authenticator still works.',
    registering: 'Waiting for the authenticator…',
    authenticating: 'Waiting for the authenticator…',
    regOk: 'Passkey registered and stored.',
    authOk: 'Authentication succeeded — signature verified with the stored public key.',
    authBad: 'Signature verification FAILED.',
    deleted: 'Credential deleted.',
    exported: 'Credentials exported (public parts only).',
    simNote: 'Simulated ceremony — key pair generated with WebCrypto, private key kept in memory only.',
    challenge: 'Challenge',
    rpId: 'RP ID',
    origin: 'Origin',
    flags: 'Flags',
    aaguid: 'AAGUID',
    alg: 'Algorithm',
    credId: 'Credential ID',
    sigOk: 'Signature: VALID',
    sigBad: 'Signature: INVALID',
    uv: 'User verified',
    up: 'User present',
    real: 'Real authenticator',
    virtual: 'Virtual (simulator)',
    copied: 'Copied to clipboard.',
    langBtn: '日本語',
  },
  ja: {
    subtitle: 'パスキーを登録し、認証して、署名をローカルで検証する — サーバ不要・バックエンド不要。',
    support: 'ブラウザ対応状況',
    register: '1 · パスキーを登録',
    authenticate: '2 · 認証する',
    credentials: '登録済みクレデンシャル',
    log: 'イベントログ',
    username: 'ユーザー名',
    displayName: '表示名',
    algorithm: 'アルゴリズム',
    useVirtual: '仮想認証器（シミュレータ）を使う',
    useVirtualHint: 'WebCryptoの鍵ペアでページ内で儀式を実行します。プラットフォーム認証器が無い場合に使えます。',
    registerBtn: 'パスキーを登録',
    authBtn: '認証する',
    authSelectHint: 'クレデンシャルを選んで認証します。署名はこのページ内でWebCryptoにより検証されます。',
    noCreds: 'まだクレデンシャルがありません。上で登録するか、仮想認証器を試してください。',
    counter: 'カウンタ',
    created: '作成日時',
    source: '種別',
    actions: '操作',
    delete: '削除',
    export: 'JSONで書き出し',
    clearLog: 'ログを消去',
    verified: '署名を検証しました',
    failed: '検証に失敗しました',
    ready: '準備完了。',
    needSecure: 'WebAuthnにはセキュアコンテキスト（https または localhost）が必要です。このページは該当しないため実機の儀式は無効です — 仮想認証器は使えます。',
    noWebAuthn: 'このブラウザはWebAuthnに対応していません。仮想認証器は使えます。',
    registering: '認証器を待っています…',
    authenticating: '認証器を待っています…',
    regOk: 'パスキーを登録して保存しました。',
    authOk: '認証に成功しました — 保存された公開鍵で署名を検証しました。',
    authBad: '署名の検証に失敗しました。',
    deleted: 'クレデンシャルを削除しました。',
    exported: 'クレデンシャルを書き出しました（公開部分のみ）。',
    simNote: 'シミュレーションによる儀式 — 鍵ペアはWebCryptoで生成し、秘密鍵はメモリ内にのみ保持します。',
    challenge: 'チャレンジ',
    rpId: 'RP ID',
    origin: 'オリジン',
    flags: 'フラグ',
    aaguid: 'AAGUID',
    alg: 'アルゴリズム',
    credId: 'クレデンシャルID',
    sigOk: '署名：有効',
    sigBad: '署名：無効',
    uv: 'ユーザー検証済み',
    up: 'ユーザー在席',
    real: '実機の認証器',
    virtual: '仮想（シミュレータ）',
    copied: 'クリップボードにコピーしました。',
    langBtn: 'English',
  },
};

let lang = 'en';
const t = (key) => I18N[lang][key] || I18N.en[key] || key;

// -------------------------------------------------------------------- state
let credentials = loadCredentials();
// Virtual authenticator: credId (b64url) -> { privateKey, keyType, counter }
const virtualKeys = new Map();
let lastChallenge = null;

function loadCredentials() {
  try {
    return JSON.parse(localStorage.getItem(STORE_KEY) || '[]');
  } catch {
    return [];
  }
}

function saveCredentials() {
  localStorage.setItem(STORE_KEY, JSON.stringify(credentials));
}

// ---------------------------------------------------------------------- log
function log(message, kind = 'info') {
  const el = document.getElementById('log');
  const time = new Date().toLocaleTimeString();
  const line = document.createElement('div');
  line.className = `log-line log-${kind}`;
  line.textContent = `[${time}] ${message}`;
  el.prepend(line);
  while (el.children.length > 200) el.lastChild.remove();
}

// ------------------------------------------------------------------ helpers
function $(id) {
  return document.getElementById(id);
}

function shortId(b64) {
  return b64.length > 16 ? `${b64.slice(0, 8)}…${b64.slice(-4)}` : b64;
}

function showResult(ok, title, details) {
  const box = $('result');
  box.className = `result ${ok ? 'ok' : 'bad'}`;
  box.innerHTML = '';
  const h = document.createElement('strong');
  h.textContent = (ok ? '✓ ' : '✗ ') + title;
  box.appendChild(h);
  if (details) {
    const pre = document.createElement('pre');
    pre.textContent = details;
    box.appendChild(pre);
  }
  box.hidden = false;
}

function buildClientData(type, challenge) {
  return new TextEncoder().encode(JSON.stringify({
    type,
    challenge: b64urlEncode(challenge),
    origin: window.location.origin,
    crossOrigin: false,
  }));
}

async function buildAuthData({ flags, counter, credentialId, coseKey, rpId }) {
  const rpIdHash = await sha256(new TextEncoder().encode(rpId));
  const header = new Uint8Array(37);
  header.set(rpIdHash, 0);
  header[32] = flags;
  new DataView(header.buffer).setUint32(33, counter);
  if (credentialId) {
    const len = new Uint8Array([credentialId.length >> 8, credentialId.length & 0xff]);
    return concatBytes(header, VIRTUAL_AAGUID, len, credentialId, cborEncode(coseKey));
  }
  return header;
}

function coseFromJwk(jwk, alg) {
  if (jwk.kty === 'EC') {
    return new Map([
      [1, 2], [3, alg], [-1, 1],
      [-2, b64urlDecode(jwk.x)], [-3, b64urlDecode(jwk.y)],
    ]);
  }
  if (jwk.kty === 'RSA') {
    return new Map([[1, 3], [3, alg], [-2, b64urlDecode(jwk.n)], [-3, b64urlDecode(jwk.e)]]);
  }
  if (jwk.kty === 'OKP') {
    return new Map([[1, 1], [3, alg], [-1, 6], [-2, b64urlDecode(jwk.x)]]);
  }
  throw new Error(`Unsupported JWK kty ${jwk.kty}`);
}

// ------------------------------------------------------- virtual authenticator
async function virtualCreate({ username, displayName, alg }) {
  const keyType = alg === -257 ? 'RSA' : alg === -8 ? 'OKP' : 'EC';
  const genParams =
    keyType === 'RSA'
      ? { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }
      : keyType === 'OKP'
        ? { name: 'Ed25519' }
        : { name: 'ECDSA', namedCurve: 'P-256' };
  const keyPair = await crypto.subtle.generateKey(genParams, true, ['sign', 'verify']);
  const jwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey);

  const credentialId = randomBytes(16);
  const challenge = randomBytes(32);
  lastChallenge = challenge;
  const clientDataJSON = buildClientData('webauthn.create', challenge);
  const rpId = window.location.hostname;
  const authData = await buildAuthData({
    flags: FLAG_USER_PRESENT | FLAG_USER_VERIFIED | FLAG_ATTESTED_CREDENTIAL,
    counter: 0,
    credentialId,
    coseKey: coseFromJwk(jwk, alg),
    rpId,
  });
  const attestationObject = cborEncode(new Map([
    ['fmt', 'none'],
    ['attStmt', new Map()],
    ['authData', authData],
  ]));
  virtualKeys.set(b64urlEncode(credentialId), { privateKey: keyPair.privateKey, keyType, counter: 0 });
  return {
    id: b64urlEncode(credentialId),
    rawId: credentialId,
    response: { clientDataJSON, attestationObject },
    _virtual: { username, displayName },
  };
}

async function virtualGet(cred) {
  const entry = virtualKeys.get(cred.id);
  if (!entry) throw new Error('Virtual key not found (page was reloaded — virtual keys live in memory only).');
  entry.counter += 1;
  const challenge = randomBytes(32);
  lastChallenge = challenge;
  const clientDataJSON = buildClientData('webauthn.get', challenge);
  const rpId = window.location.hostname;
  const authData = await buildAuthData({
    flags: FLAG_USER_PRESENT | FLAG_USER_VERIFIED,
    counter: entry.counter,
    rpId,
  });
  const signature = await signAssertion({
    privateKey: entry.privateKey,
    keyType: entry.keyType,
    alg: cred.alg,
    authenticatorData: authData,
    clientDataJSON,
  });
  return {
    id: cred.id,
    rawId: b64urlDecode(cred.id),
    response: {
      clientDataJSON,
      authenticatorData: authData,
      signature,
      userHandle: new TextEncoder().encode(cred.name),
    },
  };
}

// ------------------------------------------------------------- real ceremonies
async function realCreate({ username, displayName, alg }) {
  const challenge = randomBytes(32);
  lastChallenge = challenge;
  const options = {
    publicKey: {
      rp: { name: 'Passkey Lab', id: window.location.hostname },
      user: {
        id: randomBytes(16),
        name: username,
        displayName,
      },
      challenge,
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 },
        { type: 'public-key', alg: -257 },
        { type: 'public-key', alg: -8 },
      ].filter((p) => p.alg === alg).concat([{ type: 'public-key', alg: -7 }]),
      timeout: 60000,
      attestation: 'none',
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'preferred' },
    },
  };
  const credential = await navigator.credentials.create(options);
  return credential;
}

async function realGet(cred) {
  const challenge = randomBytes(32);
  lastChallenge = challenge;
  return navigator.credentials.get({
    publicKey: {
      challenge,
      rpId: window.location.hostname,
      allowCredentials: [{ type: 'public-key', id: b64urlDecode(cred.id), transports: cred.transports || undefined }],
      userVerification: 'preferred',
      timeout: 60000,
    },
  });
}

// ------------------------------------------------------------------ register
async function handleRegister() {
  const username = $('username').value.trim() || 'demo-user';
  const displayName = $('display-name').value.trim() || username;
  const alg = parseInt($('algorithm').value, 10);
  const useVirtual = $('use-virtual').checked;
  $('register-btn').disabled = true;
  log(t('registering'));
  try {
    const credential = useVirtual
      ? await virtualCreate({ username, displayName, alg })
      : await realCreate({ username, displayName, alg });

    // --- verify the creation response (same path for real and virtual) ---
    const clientData = parseClientDataJSON(credential.response.clientDataJSON);
    verifyClientData(clientData, 'webauthn.create', b64urlEncode(lastChallenge), window.location.origin);
    const { value: attObj } = cborDecode(new Uint8Array(credential.response.attestationObject));
    const authData = new Uint8Array(attObj.get('authData'));
    const parsed = parseAuthenticatorData(authData);
    const expectedRpHash = toHex(await sha256(new TextEncoder().encode(window.location.hostname)));
    if (parsed.rpIdHashHex !== expectedRpHash) throw new Error('rpIdHash mismatch');
    if (!parsed.userPresent) throw new Error('User Present flag not set');
    if (!parsed.coseKey) throw new Error('No attested credential in authenticatorData');
    const jwk = coseToJwk(parsed.coseKey);
    const record = {
      id: b64urlEncode(new Uint8Array(credential.rawId)),
      name: username,
      displayName,
      createdAt: new Date().toISOString(),
      alg: parsed.coseKey.get(3),
      aaguid: parsed.aaguidHex,
      counter: parsed.counter,
      publicKeyJwk: jwk,
      rpId: window.location.hostname,
      origin: window.location.origin,
      source: useVirtual ? 'virtual' : 'real',
      transports: credential.response.getTransports ? credential.response.getTransports() : [],
    };
    credentials.push(record);
    saveCredentials();
    renderCredentials();
    log(`${t('regOk')} (${algName(record.alg)}, AAGUID ${record.aaguid.slice(0, 8)}…)`, 'ok');
    if (useVirtual) log(t('simNote'), 'info');
    showResult(true, t('verified'), [
      `${t('credId')}: ${record.id}`,
      `${t('aaguid')}: ${record.aaguid}`,
      `${t('alg')}: ${algName(record.alg)}`,
      `${t('rpId')}: ${record.rpId} (hash matches)`,
      `${t('flags')}: UP=${parsed.userPresent} UV=${parsed.userVerified}`,
      `${t('challenge')}: ${b64urlEncode(lastChallenge)}`,
    ].join('\n'));
  } catch (err) {
    log(`Registration failed: ${err.message}`, 'bad');
    showResult(false, t('failed'), err.message);
  } finally {
    $('register-btn').disabled = false;
  }
}

// -------------------------------------------------------------- authenticate
async function handleAuthenticate() {
  const select = $('auth-select');
  const cred = credentials.find((c) => c.id === select.value);
  if (!cred) return;
  const useVirtual = cred.source === 'virtual';
  $('auth-btn').disabled = true;
  log(t('authenticating'));
  try {
    const assertion = useVirtual ? await virtualGet(cred) : await realGet(cred);

    // --- verify the assertion (same path for real and virtual) ---
    const authData = new Uint8Array(assertion.response.authenticatorData);
    const clientDataJSON = new Uint8Array(assertion.response.clientDataJSON);
    const signature = new Uint8Array(assertion.response.signature);
    const clientData = parseClientDataJSON(clientDataJSON);
    verifyClientData(clientData, 'webauthn.get', b64urlEncode(lastChallenge), window.location.origin);
    const parsed = parseAuthenticatorData(authData);
    const expectedRpHash = toHex(await sha256(new TextEncoder().encode(window.location.hostname)));
    if (parsed.rpIdHashHex !== expectedRpHash) throw new Error('rpIdHash mismatch');
    if (!parsed.userPresent) throw new Error('User Present flag not set');
    if (parsed.counter <= cred.counter && cred.source === 'real') {
      log(`Warning: signature counter did not increase (${parsed.counter} <= ${cred.counter}).`, 'bad');
    }
    const ok = await verifyAssertionSignature({
      jwk: cred.publicKeyJwk,
      alg: cred.alg,
      authenticatorData: authData,
      clientDataJSON,
      signature,
    });
    if (ok) {
      cred.counter = parsed.counter;
      saveCredentials();
      renderCredentials();
      log(t('authOk'), 'ok');
      showResult(true, t('verified'), [
        `${t('sigOk')} (${algName(cred.alg)})`,
        `${t('up')}: ${parsed.userPresent} · ${t('uv')}: ${parsed.userVerified}`,
        `${t('counter')}: ${parsed.counter}`,
        `${t('challenge')}: ${b64urlEncode(lastChallenge)}`,
      ].join('\n'));
    } else {
      log(t('authBad'), 'bad');
      showResult(false, t('failed'), t('sigBad'));
    }
  } catch (err) {
    log(`Authentication failed: ${err.message}`, 'bad');
    showResult(false, t('failed'), err.message);
  } finally {
    $('auth-btn').disabled = false;
  }
}

// ------------------------------------------------------------ credentials UI
function renderCredentials() {
  const tbody = $('cred-rows');
  tbody.innerHTML = '';
  const select = $('auth-select');
  select.innerHTML = '';
  $('auth-btn').disabled = credentials.length === 0;
  $('export-btn').disabled = credentials.length === 0;

  if (credentials.length === 0) {
    const row = document.createElement('tr');
    const cell = document.createElement('td');
    cell.colSpan = 6;
    cell.textContent = t('noCreds');
    row.appendChild(cell);
    tbody.appendChild(row);
    return;
  }
  for (const cred of credentials) {
    const row = document.createElement('tr');
    const cells = [
      cred.name,
      shortId(cred.id),
      algName(cred.alg),
      String(cred.counter),
      cred.source === 'virtual' ? t('virtual') : t('real'),
      new Date(cred.createdAt).toLocaleString(),
    ];
    for (const text of cells) {
      const td = document.createElement('td');
      td.textContent = text;
      row.appendChild(td);
    }
    const actionTd = document.createElement('td');
    const del = document.createElement('button');
    del.className = 'btn danger small';
    del.textContent = t('delete');
    del.addEventListener('click', () => {
      credentials = credentials.filter((c) => c.id !== cred.id);
      virtualKeys.delete(cred.id);
      saveCredentials();
      renderCredentials();
      log(t('deleted'), 'info');
    });
    actionTd.appendChild(del);
    row.appendChild(actionTd);
    tbody.appendChild(row);

    const opt = document.createElement('option');
    opt.value = cred.id;
    opt.textContent = `${cred.name} — ${algName(cred.alg)} (${shortId(cred.id)})`;
    select.appendChild(opt);
  }
}

function exportCredentials() {
  const blob = new Blob([JSON.stringify(credentials, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'passkey-lab-credentials.json';
  a.click();
  URL.revokeObjectURL(a.href);
  log(t('exported'), 'info');
}

// ------------------------------------------------------------------ support
async function renderSupport() {
  const rows = [];
  const add = (label, value, ok) => rows.push({ label, value, ok });
  add('window.PublicKeyCredential', String(typeof window.PublicKeyCredential !== 'undefined'), typeof window.PublicKeyCredential !== 'undefined');
  add('Secure context (https/localhost)', String(window.isSecureContext), window.isSecureContext);
  if (window.PublicKeyCredential) {
    try {
      add('Platform authenticator (UVPA)', String(await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()), true);
    } catch { add('Platform authenticator (UVPA)', 'unknown', false); }
    if (PublicKeyCredential.isConditionalMediationAvailable) {
      try {
        add('Conditional mediation', String(await PublicKeyCredential.isConditionalMediationAvailable()), true);
      } catch { add('Conditional mediation', 'unknown', false); }
    }
  }
  add('Virtual authenticator (built-in)', 'available', true);
  const tbody = $('support-rows');
  tbody.innerHTML = '';
  for (const row of rows) {
    const tr = document.createElement('tr');
    const td1 = document.createElement('td');
    td1.textContent = row.label;
    const td2 = document.createElement('td');
    td2.textContent = row.value;
    td2.className = row.ok ? 'yes' : 'no';
    tr.appendChild(td1);
    tr.appendChild(td2);
    tbody.appendChild(tr);
  }
  if (!window.isSecureContext) log(t('needSecure'), 'bad');
  if (typeof window.PublicKeyCredential === 'undefined') log(t('noWebAuthn'), 'bad');
  if (!window.isSecureContext || typeof window.PublicKeyCredential === 'undefined') {
    $('use-virtual').checked = true;
  }
}

// ---------------------------------------------------------------------- i18n
function applyI18n() {
  document.querySelectorAll('[data-i18n]').forEach((el) => {
    el.textContent = t(el.dataset.i18n);
  });
  document.querySelectorAll('[data-i18n-ph]').forEach((el) => {
    el.placeholder = t(el.dataset.i18nPh);
  });
  $('lang-btn').textContent = t('langBtn');
  document.documentElement.lang = lang === 'ja' ? 'ja' : 'en';
  renderCredentials();
}

// ---------------------------------------------------------------------- init
document.addEventListener('DOMContentLoaded', () => {
  $('register-btn').addEventListener('click', handleRegister);
  $('auth-btn').addEventListener('click', handleAuthenticate);
  $('export-btn').addEventListener('click', exportCredentials);
  $('clear-log-btn').addEventListener('click', () => { $('log').innerHTML = ''; });
  $('lang-btn').addEventListener('click', () => {
    lang = lang === 'en' ? 'ja' : 'en';
    applyI18n();
  });
  applyI18n();
  renderSupport();
  log(t('ready'));
});
