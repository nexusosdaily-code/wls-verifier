# WLS Verifier Post-Quantum Release Disclosure — 6 December 2026

**Date:** 6 December 2026  
**Scope:** Offline `WLS_PQ_ENVELOPE/1` verification support deployed to `https://wls-verify.live` (reproducible archive SHA-256 `26388de107ab70a26b466fc1bec25a67f9a934f93e4d520edd7b279ff35cab42`).  
**Nature of this PR:** Documentation disclosure only. It preserves `main`'s verifier source, `releases/v2026.12.05-95063c19/`, lockfile, and CI workflows unchanged. Syncing the updated source inputs (`shared/wls-pq-envelope.ts`, `RelayProofCheck.tsx`, `scripts/wls-verifier-release/build.mjs`, `RELEASE_SHA256`) and release archive into `nexusosdaily-code/wls-verifier` will be proposed as a separate, independently reviewable release PR.

---

## 1. What Changed in the Live `wls-verify.live` Static Release

- **Offline `WLS_PQ_ENVELOPE/1` outer-signature & receipt checks:** `artifacts/wls-verifier/src/RelayProofCheck.tsx` now verifies ML-DSA-65 (FIPS 204) outer envelope signatures and signed `-k` return receipts (`WLS_PQ_RECEIPT/1`) strictly offline in the browser.
- **Reproducible build inputs updated:** Added `shared/wls-pq-envelope.ts` to the reproducible release input manifest in `scripts/wls-verifier-release/build.mjs` (source commit `9613e75b` in the NexusOS workspace).
- **Reproducible static release archive:** Built `wls-verifier-release-pq-2026-12-06.tar` with **SHA-256 `26388de107ab70a26b466fc1bec25a67f9a934f93e4d520edd7b279ff35cab42`**, pinned in `wnsp.io`'s mirror directory (`scripts/wls-verifier-release/mirror/RELEASE_SHA256`), and deployed to `https://wls-verify.live`.

---

## 2. Live Verification Results (6 December 2026)

Read-only HTTP verification against `https://wls-verify.live` confirmed:

- **Byte-for-byte archive match:** All 7 served files under `site/` (`index.html`, `assets/index-CQ5YrthJ.css`, `assets/index-CkeFlmRg.js`, `assets/transaction-reconciliation-example-hWUfg9wY.js`, `favicon.svg`, `offline-sw.js`, and `robots.txt`) returned `200 OK` and matched the reproducible archive `26388de107ab70a26b466fc1bec25a67f9a934f93e4d520edd7b279ff35cab42` **byte-for-byte**.
- **Zero cookies:** No `Set-Cookie` header on any response.
- **Strict CSP active:** `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'none'; worker-src 'self' blob:; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`.

---

## 3. Verifier-Specific Security Boundaries

- **Outer-only offline inspection:** `wls-verify.live` verifies outer ML-DSA-65 signatures and receipt integrity offline. It never holds decryption keys, never decrypts `WLS_PQ_ENVELOPE/1` payload lanes, and makes zero network requests (`connect-src 'none'`).
- **Cryptographic basis & audit status:** `WLS_PQ_ENVELOPE/1` relies on standard NIST ML-KEM-768 (FIPS 203), ML-DSA-65 (FIPS 204), AES-256-GCM, and HKDF-SHA256; `(wdm, oam, pol, dir)` coordinate AAD binding does **not** replace standard cryptography. The combined envelope composition has not yet undergone an independent external cryptographic audit.
- **Hosting & reproducibility boundary:** `wls-verify.live` remains hosted on the founder's Replit Static account and is **not** independently operated. The release archive is not cryptographically signed; authenticity rests on independent rebuilds matching the pinned SHA-256 once the source sync PR is merged.
- **Wider NexusOS encryption context:** For Wave Vault on-device sealing, chunked containers (`WLS_PQ_CHUNKED_VAULT/1`), per-recipient ML-KEM-768 key wrapping, and WebRTC P2P encrypted file exchange & notes on `wnsp.io`, see `docs/encryption-disclosure-20261206.md` in `nexusosdaily-code/NexusOS` (PR #53).
