# 🔑 Passkey Lab

**WebAuthn / Passkey lab that runs entirely in the browser — no server, no backend.**

Register a passkey, authenticate with it, and watch the signature get verified locally with WebCrypto. Includes a built-in **virtual authenticator** so the full ceremony works on any machine, even without a platform authenticator.

**Live demo:** https://shunichi19990314-oss.github.io/passkey-lab/

![CI](https://github.com/shunichi19990314-oss/passkey-lab/actions/workflows/ci.yml/badge.svg)

## What's new

Most WebAuthn demos stop at "it worked" and hand verification off to a server. Passkey Lab closes the loop **in the browser**:

- **Full client-side verification** — the page checks the challenge, origin, `rpIdHash`, User Present flag, signature counter, and the **signature itself** using WebCrypto and the stored public key. Nothing leaves the browser at any step.
- **Hand-written CBOR decoder** — the raw `attestationObject` and `authenticatorData` are parsed with ~150 lines of dependency-free code, and the COSE public key is converted to JWK (ES256 / RS256 / EdDSA).
- **Virtual authenticator** — a WebCrypto-based simulator that runs the exact same register/authenticate/verify code paths in-page, so the demo works on any browser, including ones with no platform authenticator.
- **Zero dependencies, zero network** — no CDN, no model downloads, no backend. Open the page and it works.

## How it works

1. **Register** — the browser asks your authenticator (platform biometrics, security key, or the built-in virtual one) to create a key pair. The private key never leaves the authenticator; only the public key, credential ID and AAGUID are stored (localStorage).
2. **Authenticate** — the page issues a fresh random challenge. The authenticator signs `authenticatorData || SHA-256(clientDataJSON)` with the private key.
3. **Verify** — this page checks the challenge, origin, `rpIdHash`, User Present flag and the signature itself, using WebCrypto and the stored public key.

## Features

- Register / authenticate with ES256, RS256, or EdDSA
- Real platform authenticator support (Touch ID / Windows Hello / security keys)
- Virtual authenticator simulator (works anywhere)
- Signature verification with WebCrypto, counter tracking, AAGUID display
- Credential list with export (public parts only, JSON)
- English UI with 日本語 toggle
- Support matrix (WebAuthn, secure context, platform authenticator, conditional mediation)

## Development

```bash
# run the tests (Node 20+)
node --test tests/*.test.js
```

The core logic lives in `webauthn.js` (pure, no DOM — base64url, CBOR, `authenticatorData` parsing, COSE → JWK, signature verification). `app.js` is the browser UI. Tests cover the parser, CBOR round-trips, and a real ES256 sign/verify cycle with WebCrypto.

## Security note

This is a **lab, not production auth**: verification happens client-side, so it proves the cryptography, not the identity of a remote user. Virtual-authenticator private keys live in memory only and vanish on reload.

## License

MIT — see [LICENSE](LICENSE).

---

## 日本語説明

**サーバ不要・バックエンド不要のブラウザ完結 WebAuthn / パスキー実験場。**

パスキーを登録し、認証して、署名がWebCryptoでローカル検証される様子を確認できます。プラットフォーム認証器が無い環境でも、内蔵の**仮想認証器**シミュレータで完全な儀式を体験できます。

### 何が新しいのか

既存のWebAuthnデモの多くは「動いた」で終わり、検証はサーバ任せです。Passkey Labは検証までブラウザ内で完結させます。

- **完全なクライアント側検証** — チャレンジ、オリジン、`rpIdHash`、User Presentフラグ、署名カウンタ、そして**署名そのもの**を、保存された公開鍵とWebCryptoで検証。ブラウザの外に何も出ません。
- **自作CBORデコーダ** — 生の `attestationObject` と `authenticatorData` を約150行の依存ゼロコードでパースし、COSE公開鍵をJWKに変換（ES256 / RS256 / EdDSA対応）。
- **仮想認証器** — WebCryptoベースのシミュレータが、実機と同じ登録・認証・検証のコードパスをページ内で実行。認証器の無いブラウザでもデモが動きます。
- **依存ゼロ・ネットワーク不要** — CDNもモデルダウンロードもバックエンドも無し。ページを開くだけで動きます。

### 使い方

1. ユーザー名とアルゴリズムを選び「Register passkey」（実機の認証器が無ければ「仮想認証器」にチェック）。
2. 登録済みクレデンシャルを選んで「Authenticate」。署名が検証され、結果が表示されます。
3. テストは `node --test tests/*.test.js` で実行できます（現在13件）。

※これは実験用ツールであり、本番の認証基盤ではありません。検証はクライアント側で行われるため、暗号の正しさを証明するもので、リモートユーザーの身元を保証するものではありません。
