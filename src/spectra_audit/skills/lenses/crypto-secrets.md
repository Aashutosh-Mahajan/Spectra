---
id: crypto-secrets
name: Secrets & crypto
order: 3
hue: "#ffc24b"
summary: Keys, passwords, encryption, randomness and TLS
kinds: [source, config, infra]
strong: '(?i)\b(?:hashlib|bcrypt|argon2|scrypt|pbkdf2|crypto\.\w+|cipher|encrypt\w*|decrypt\w*|hmac|\w*_?secret\w*|private_?key|api_?key|jwt|sign(?:ature|ing)|SecureRandom|MessageDigest|openssl_\w+|createHash|createCipher\w*|Fernet|nonce|salt)\b'
weak: '(?i)\b(?:password|passwd|token|random|environ|getenv|process\.env|verify|tls|ssl|certificate|logger?\.(?:info|debug|error))\b'
paths: '(?i)(crypt|secret|key|token|password|hash|sign|jwt|config|setting|env|auth|session|webhook|payment)'
---
## Mission
Find secrets that leak and cryptography that does not protect what it claims to.

## Procedure
1. Follow each secret from where it is loaded to every place it goes: logs, exceptions, URLs, command lines, client bundles, API replies, analytics, caches, error trackers.
2. Look at fallbacks first. `getenv("SECRET", "dev")` or a key generated when the variable is empty means production can run with a key anyone knows, or one that changes on every restart.
3. For each cryptographic call ask what it is for, then whether the primitive fits:
   - Passwords need a slow, salted hash with sane cost. Look for a legacy path that still accepts the old hash.
   - Encryption needs authentication (GCM, ChaCha20-Poly1305, or a MAC checked first) and a nonce that never repeats for a key. Look for fixed, zero or counter-from-start nonces.
   - Signatures must cover every field that matters, in an unambiguous encoding, and be compared in constant time.
   - Keys need full entropy: not a password used directly, not truncated, one key per purpose.
4. Tokens, invite codes, file names and ids that act as a password must come from a secure generator and hold at least 128 bits.
5. TLS: find every way verification can be turned off, including through configuration or an environment variable.

## Patterns
### python
- `random` for tokens, `uuid1`, `hashlib.sha256(password)`, `AES.MODE_ECB`, `verify=False`, `settings.SECRET_KEY` with a literal default, `logging` of request bodies or headers.
### javascript
- `Math.random`, `createCipher`, `jwt.sign(..., process.env.SECRET || "secret")`, secrets behind `NEXT_PUBLIC_`/`VITE_`, keys passed as props to client components, `console.log(config)`.
### java
- `Cipher.getInstance("AES")` is ECB, `new Random()` for tokens, `MessageDigest` for passwords, static IV, trust managers that accept everything.
### go
- `math/rand` for tokens, `InsecureSkipVerify`, reused nonce in `gcm.Seal`, `==` on MACs instead of `hmac.Equal`.
### php
- `md5`/`sha1` on passwords, `mt_rand`, `openssl_encrypt` without a tag check, `CURLOPT_SSL_VERIFYPEER` off.
### ruby
- `rand` for tokens, `Digest::MD5`, `VERIFY_NONE`, secrets in `config/*.yml` read into logs.
### csharp
- `System.Random`, `MD5`, `CipherMode.ECB`, certificate callbacks that return true, connection strings in code.
### c
- `rand()`, `memcmp` on MACs, key material left on the stack or freed without clearing.

## Not findings
- MD5 or SHA-1 for cache keys, ETags or file checksums with no attacker involved.
- Public keys, publishable or anonymous client keys, example values.
- Secrets read from the environment or a secret manager with no fallback.
- `random` for jitter, sampling, tests or games without stakes.

## Proof
For a leak: where the secret is read and the exact line that exposes it, and who can see that place. For crypto: what an attacker holds, what they compute, and what they gain. Never paste a secret into a report; Spectra masks it.

## Severity
- Known or default signing key in production: `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` (9.1)
- Fast password hash: `AV:N/AC:H/PR:H/UI:N/S:U/C:H/I:N/A:N` (4.4), higher when the hashes are exposed elsewhere
- Verification off on a connection that carries credentials: `AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N` (7.4)

## CWE
hard-coded credential 798, secret in log 532, exposed secret 200, weak password hash 916, broken algorithm 327, missing authentication of data 353, nonce reuse 323, weak random 338, low entropy 331, certificate check 295, timing 208, insecure default 1188
