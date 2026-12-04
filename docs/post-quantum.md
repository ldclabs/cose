# Post-Quantum Cryptography Support in `github.com/ldclabs/cose`

This document describes post-quantum COSE capabilities in `github.com/ldclabs/cose`, covering finalized IETF standards and the `draft-ietf-cose-hpke-27` protocol abstraction layer.

## Standards Coverage

| Area | Specification | Status | Package / Entry Point |
| --- | --- | --- | --- |
| Algorithm Key Pair (`AKP`) keys & pure ML-DSA-44/65/87 | [RFC 9964](https://datatracker.ietf.org/doc/html/rfc9964) | Supported | `iana`, `key`, `key/mldsa` |
| COSE Key Thumbprints (incl. AKP §6) | [RFC 9679](https://datatracker.ietf.org/doc/html/rfc9679), RFC 9964 §6 | Supported | `key` (`ThumbprintInput`, `Thumbprint`) |
| Fully-specified classical algorithms (`Ed25519`, `ESP256/384/512`) | [RFC 9864](https://datatracker.ietf.org/doc/html/rfc9864) | Supported | `iana`, `key/ed25519`, `key/ecdsa` |
| COSE Hash Envelope (`258`/`259`/`260`) | [RFC 9995](https://datatracker.ietf.org/doc/html/rfc9995) | Supported | `cose` (`HashEnvelope`) |
| COSE-HPKE protocol abstraction (`Encrypt0` & `Recipient`) | [draft-ietf-cose-hpke-27](https://datatracker.ietf.org/doc/draft-ietf-cose-hpke/27/) | Protocol abstraction | `cose` (`HPKESealer`, `HPKEOpener`, `HPKERecipientStructure`) |
| Unassigned IANA numbers (COSE-HPKE alg/header IDs, ML-KEM, SLH-DSA, PQ/T hybrid) | Pending IANA allocation | Intentionally omitted from `iana` | Supply negotiated values via caller config |

## 1. AKP Keys and COSE Key Thumbprints

`key` models RFC 9964 Algorithm Key Pair (`kty = 7`) keys without requiring the `key/mldsa` package:

- Use `key.NewAKPPublicKey(alg, pub)` and `key.NewAKPPrivateKey(alg, pub, priv)` to construct validated AKP keys.
- Use `k.AKPPub()` and `k.AKPPriv()` to access labels `-1` and `-2`; both verify `k.Kty() == iana.KeyTypeAKP` before reading type-specific parameters.
- All CBOR, JSON, and text encodings of `key.Key` enforce `CheckAKP()` for AKP keys, including ML-DSA public key lengths (`1312` / `1952` / `2592` bytes) and 32-byte private seeds.
- `k.ThumbprintInput()` produces RFC 8949 §4.2.1 Core Deterministic CBOR for `OKP`, uncompressed `EC2`, `RSA`, `Symmetric`, `HSS-LMS`, and `AKP` (`{1: 7, 3: alg, -1: pub}`). For EC keys, supply public coordinates and convert compressed points to uncompressed form first. `k.Thumbprint(0)` hashes that input with SHA-256.

## 2. ML-DSA Signatures (`github.com/ldclabs/cose/key/mldsa`)

`key/mldsa` implements pure ML-DSA (`ctx = ""`) for `AlgorithmML_DSA_44 (-48)`, `AlgorithmML_DSA_65 (-49)`, and `AlgorithmML_DSA_87 (-50)` backed by `filippo.io/mldsa` (pure Go, zero transitive dependencies). Importing `key/mldsa` (or `key/all`) registers signers and verifiers in the `key` registry.

- **Hedged signing by default:** `priv.Signer()` and `mldsa.NewSigner(priv)` default to FIPS 204 hedged signing.
- **Explicit deterministic signing:** use `mldsa.NewDeterministicSigner(priv)`, `mldsa.NewSignerWithMode(priv, mldsa.SigningModeDeterministic)`, or `(*mldsa.Signer).SignDeterministic(data)`.
- **Key validation:** `KeyToPrivate`, `ToPublicKey`, and `NewSigner` enforce RFC 9964 §7.4 consistency (the stored `pub` parameter must match the public key derived from the 32-byte `priv` seed) and `key_ops` restrictions.

See [`examples/sign1-mldsa/main.go`](../examples/sign1-mldsa/main.go) for a complete runnable example.

## 3. Fully-Specified Classical Algorithms (RFC 9864)

- `key/ed25519` accepts `iana.AlgorithmEd25519 (-19)` alongside `iana.AlgorithmEdDSA (-8)` (default). Use `ed25519.GenerateKeyWithAlg(iana.AlgorithmEd25519)` to opt in.
- `key/ecdsa` accepts `iana.AlgorithmESP256 (-9)`, `iana.AlgorithmESP384 (-51)`, and `iana.AlgorithmESP512 (-52)` alongside `AlgorithmES256/384/512`.

## 4. COSE Hash Envelope (RFC 9995)

`cose.HashEnvelope` manages protected headers `258` (`payload hash alg`), `259` (`payload preimage content type`), and `260` (`payload location`):

- Requires a recognized IANA COSE hash or XOF algorithm (`IsRecognizedHashAlg`).
- Rejects `content type (3)` in either header bucket (RFC 9995 §4) and rejects `258..=260` in unprotected headers.
- `ApplyToProtected` replaces Hash Envelope metadata atomically, clearing omitted optional headers unless doing so would remove a label listed in `crit`.
- Extract validated metadata with `msg.HashEnvelope()` on `Sign1Message`, `SignMessage`, `Mac0Message`, and `MacMessage`.
- Labels `258..=260` are not auto-understood by `CheckCriticalHeaders`; pass them explicitly when your application enforces critical Hash Envelope headers.

## 5. COSE-HPKE Protocol Abstraction (`draft-ietf-cose-hpke-27`)

Unassigned COSE-HPKE header and algorithm identifiers are intentionally omitted from `iana`. Callers supply negotiated labels via `cose.NewHPKEHeaderLabels(ek, pskID)` (draft-27 examples use `(-4, -5)`) and plug in any concrete HPKE backend (including Go 1.26's standard library `crypto/hpke`, such as `hpke.MLKEM768X25519()`).

- **Header label validation:** `CanBeHPKELabel` rejects reserved label `0` and all IANA-registered non-HPKE COSE header parameters and header algorithm parameters.
- **Integrated Encryption (`COSE_Encrypt0`):** `EncryptHPKE`, `EncryptHPKEAndEncode`, `EncryptHPKEDetached`, `DecryptHPKE`, `DecryptHPKEDetached`, `DecryptEncrypt0HPKEMessage`, `DecryptEncrypt0HPKEMessageDetached`, plus two-step `PrepareHPKEEncryption`, `SetHPKECiphertext`, and `PrepareHPKEDecryption`.
- **Key Encryption (`COSE_recipient`):** `EncryptCEKHPKE`, `DecryptCEKHPKE`, `HPKERecipientStructure`, plus two-step `PrepareHPKECEKEncryption`, `SetHPKEEncryptedCEK`, and `PrepareHPKECEKDecryption`.
- When a received recipient uses an out-of-band suite, pass the negotiated labels to `PrepareHPKECEKDecryption` or use `DecryptCEKHPKE` with the configured opener. The decryption context exposes the ciphertext, encapsulated key, AAD, and info for an external opener.
- **Protocol invariants enforced:**
  - Rejects `IV (5)` and `Partial IV (6)` in either bucket; `ek` is unprotected and non-empty; declared `alg` and `psk_id` are protected; out-of-band suites omit `alg`.
  - `mode_psk` requires a non-empty `psk_id` on both seal and open and auto-understands `psk_id` in `crit`; `mode_base` forbids `psk_id` and does not auto-understand it.
  - `CheckCriticalHeaders` fails closed on unknown critical headers; `kid` checks run after header and critical-header validation.
  - Header preparation is transactional (rolls back on error), aborted encryptions cannot be committed via `Set*`, and `HPKERecipientStructure` preserves decoded wire protected bytes verbatim (including non-canonical encodings).
