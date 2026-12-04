# WLS Verifier Governance & Community Handover Rules

**Status:** Phase 1 active (adopted 4 December 2026). Handover is **not yet enacted**; repository admin and `wls-verify.live` DNS remain with the NexusOS founder until Phase 3 criteria below are satisfied.

## Core Principle

The public — not NexusOS, not its founder, and not any single individual — should ultimately operate and govern WLS Verifier, much as no single party owns or operates Bitcoin. **The trust anchor is the multi-operator co-signed release SHA-256 in Git, never a single domain.**

---

## 1. Anti-Sybil Steward Eligibility Rules

Spinning up multiple mirrors is cheap and must never allow one person or group to capture governance. Mirror hosting and governance voting are strictly separated:

1. **One person, one vote (never one mirror = one vote).** Running 10 mirrors still grants at most 1 steward seat. Organizational, corporate, and proxy votes are prohibited.
2. **90-day continuous mirror probation.** A steward candidate must operate a public, zero-cookie HTTPS mirror matching the pinned release SHA-256 (verified by `scripts/wls-verifier-release/check.mjs`) continuously for at least **90 days**.
3. **Reproducible-build track record.** Before admission, a candidate must independently rebuild the verifier from source and submit matching SHA-256 attestations across at least **2 consecutive releases** (via PRs under `releases/` and/or `wnsp.io/marketplace`).
4. **Public conflict-of-interest disclosure.** Every candidate must publicly disclose in `KEYS.md` any affiliation with NexusOS, the founder, or any existing steward, along with their mirror's hosting provider and jurisdiction.
5. **Admission by majority vote — never self-signup.** Registering a mirror builds a public track record; it never automatically grants voting or signing rights. New stewards are admitted by a **>51% majority vote** of existing verified stewards/community reviewers.
6. **Cap on NexusOS / founder seats.** Once Phase 3 handover is enacted, founder- and NexusOS-affiliated accounts may hold at most **1 steward seat** (or non-voting observer status) so NexusOS can never outvote independent stewards.
7. **Fixed terms, inactivity, and removal.**
   - Steward terms last **3 years** and are renewable by majority vote.
   - Missing **3 consecutive release sign-offs** automatically moves a seat to inactive status until reinstated.
   - A steward may be removed by a **2/3 supermajority vote** for signing a tampered build, impersonation, or operating undisclosed Sybil identities.

---

## 2. Multi-Operator Release Sign-Off (M-of-N Gate)

No single person should be able to publish an official release once handover is enacted:

1. A release candidate tag (for example `v1.2.0-rc1`) is pushed to this repository and passes automated double-build reproducibility CI.
2. Each steward independently runs `node scripts/wls-verifier-release/build.mjs <commit> release.tar` on their own machine, verifies the archive SHA-256, and signs an attestation file with their key registered in `KEYS.md`.
3. Stewards open pull requests adding their signed attestations under `releases/<tag>/attestations/<handle>.json`.
4. **Signing threshold:**
   - **Initial handover (Phase 3):** at least **2-of-3** independent stewards must submit matching SHA-256 attestations.
   - **Expanded pool (5+ stewards):** at least **3-of-5** independent stewards.
5. **Mismatch halt rule:** Any unexplained SHA-256 mismatch reported by a verified steward halts the release immediately until the cause is identified and resolved publicly.

---

## 3. Phased Handover Roadmap

| Phase | Milestone | Current Status |
| --- | --- | --- |
| **Phase 1** | Standalone public `wls-verifier` repo, automated double-build reproducible CI, written `GOVERNANCE.md`, `KEYS.md`, `MIRRORS.md`, and `SECURITY.md`. Founder discloses current custody openly. | **Complete (4 Dec 2026)** |
| **Phase 2** | First 3+ independent operators complete the 90-day zero-cookie mirror probation and co-sign at least 2 consecutive releases with matching SHA-256 hashes. | **Open — recruiting independent mirror operators** |
| **Phase 3** | Transfer repository to a multi-steward GitHub Organization, enable M-of-N branch protection on `main`, and update the mirror kit (`start.sh`) to require M-of-N steward signatures before serving an archive. | **Pending Phase 2** |
| **Phase 4** | Place `wls-verify.live` under multi-custody/trust control or treat it as one mirror among equals in `MIRRORS.md`, with the multi-signed release hash in Git as the sole authority. | **Pending Phase 3** |
