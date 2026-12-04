# WLS Verifier Steward Key Registry

This file lists the public signing keys of admitted WLS Verifier stewards who co-sign reproducible releases under [GOVERNANCE.md](GOVERNANCE.md).

## Current Registry Status (Phase 1 — 4 December 2026)

- **Admitted independent community stewards:** `0` (Phase 2 probation & track-record building is open)
- **Current repository custodian (disclosed, not independent):** `nexusosdaily-code` (NexusOS founder account)

## Steward Entry Format (for Phase 2/3 Admission PRs)

When a steward candidate completes the 90-day probation and 2-release reproducible build track record and is admitted by majority vote, their entry is added here:

```markdown
### <handle>
- **Status:** Active steward (admitted YYYY-MM-DD, term ends YYYY-MM-DD)
- **Affiliation disclosure:** Independent / affiliated (explicit statement)
- **Mirror URL:** https://example.org (provider / jurisdiction)
- **Signing key type:** SSH Ed25519 / OpenPGP / ML-DSA-65
- **Key fingerprint:** <fingerprint>
```

## Separate Note on NexusOS Proof Issuer Keys

The public keys that NexusOS uses to sign `.wlsproof` contract and financial transfer proofs live separately in `shared/wls-live-issuer-pins.json`. Those keys are operator-custodial NexusOS issuer keys (accepted only for `contract` and `finance` proofs) — they do **not** sign verifier releases and do **not** grant steward votes.
