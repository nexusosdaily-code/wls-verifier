# Security Policy & Threat Model

## What WLS Verifier Proves (and Does Not Prove)

- **What it proves:** Cryptographic integrity and signature validity of a `.wlsproof` file against pinned issuer keys, exact block-link hash matching against exported Explorer block files, and internal hash-chain / checkpoint consistency of exported Photonic Ledger demonstration histories (`PHOTONIC-LEDGER-HISTORY/1`).
- **What it does NOT prove:** Legal enforceability, independent blockchain consensus, external fiat/BTC settlement, or independence of any single mirror operator. A same-account mirror does not protect against the account holder replacing the hosted files — always verify via `check.mjs` or rebuild from source.

## Reporting a Vulnerability or Mismatch

- If a reproducible build produces a **different SHA-256** than `scripts/wls-verifier-release/mirror/RELEASE_SHA256`, open a public GitHub issue immediately with your build environment, commit SHA, and computed SHA-256. Under [GOVERNANCE.md](GOVERNANCE.md), any unexplained mismatch halts a release.
- For sensitive security vulnerabilities affecting signature verification, CSP isolation, or host privacy, open a private security advisory on GitHub or contact the maintainer before public disclosure.
