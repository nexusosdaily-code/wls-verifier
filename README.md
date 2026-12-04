# WLS Verifier

**Standalone, zero-cookie, reproducible static verifier for WavelengthScript proofs and Photonic Ledger histories.**

- **Live disclosed mirror:** https://wls-verify.live *(currently operated from the NexusOS founder's Replit account — see [MIRRORS.md](MIRRORS.md) for operator disclosure)*
- **Current pinned release SHA-256:** `f4335835837b493c21457c488cb94b4bf058e53fc7845019e8e2fb3306d4567f`
- **Governance & handover rules:** [GOVERNANCE.md](GOVERNANCE.md)
- **Steward key registry:** [KEYS.md](KEYS.md)
- **Known mirrors:** [MIRRORS.md](MIRRORS.md)
- **Security & threat model:** [SECURITY.md](SECURITY.md)
- **Release co-signing attestations:** [releases/README.md](releases/README.md)

## Why this repository is separate from NexusOS

The verifier is intentionally separated from the main NexusOS web application so anyone can inspect, rebuild, and host it independently without trusting or installing NexusOS. **The trust anchor is the reproducible release SHA-256 co-signed by independent stewards — never any single domain or company.**

## Rebuild and verify from source (Linux x64, Node 22.23.4, pnpm 10.26.1)

```bash
# 1. Build the deterministic release archive
node scripts/wls-verifier-release/build.mjs HEAD release.tar

# 2. Confirm the SHA-256 matches scripts/wls-verifier-release/mirror/RELEASE_SHA256
sha256sum release.tar
cat scripts/wls-verifier-release/mirror/RELEASE_SHA256

# 3. Unpack and verify any live mirror's served bytes, headers, and zero-cookie policy
mkdir -p unpacked && tar -xf release.tar -C unpacked
node scripts/wls-verifier-release/check.mjs unpacked https://wls-verify.live https://wnsp.io
```

## Current stewardship status (Phase 1)

This repository is live under **Phase 1** of [GOVERNANCE.md](GOVERNANCE.md): standalone open source, deterministic double-build CI, and written anti-Sybil handover rules are in place. Repository admin and `wls-verify.live` DNS are still held by the NexusOS founder until at least 3 independent stewards complete the 90-day probation and co-sign 2 consecutive releases (Phase 3 handover).
