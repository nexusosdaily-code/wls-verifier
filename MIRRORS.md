# WLS Verifier Public Mirrors

Every hosted copy of WLS Verifier is a **mirror** of a pinned, reproducible release archive. Every mirror must honestly disclose who operates it.

- **Current pinned release SHA-256:** `f4335835837b493c21457c488cb94b4bf058e53fc7845019e8e2fb3306d4567f`
- **Verify any mirror:** `node scripts/wls-verifier-release/check.mjs <unpacked-release> <mirror-url> https://wnsp.io`

## Known Mirrors

| Mirror URL | Operator & Independence Disclosure | Hosting & Privacy Notes |
| --- | --- | --- |
| https://wls-verify.live | **NexusOS founder Replit account — NOT independent** | Replit Static hosting: zero cookies, strict CSP. Because Replit Static applies the document CSP to all files, "Prepare offline" shows Unavailable (proofs verify offline while the page stays open; full offline reload requires a self-hosted Caddy mirror via `scripts/wls-verifier-release/mirror/start.sh`). |

## Adding an Independent Mirror

1. Rebuild the release archive from source (`node scripts/wls-verifier-release/build.mjs HEAD release.tar`) and confirm its SHA-256 matches `scripts/wls-verifier-release/mirror/RELEASE_SHA256`.
2. Serve it with zero cookies and strict headers using `scripts/wls-verifier-release/mirror/start.sh` (Caddy) or equivalent static hosting.
3. Confirm `check.mjs` passes against your mirror URL.
4. Register your mirror on `https://wnsp.io/marketplace` (Mirror & Observer Bounties) and open a Pull Request adding your mirror and operator disclosure to this table.
