# Release Co-Signing Attestations

Each official release has a directory `releases/<version>/attestations/` containing one JSON attestation file per co-signing steward (`<handle>.json`).

## Attestation Schema

```json
{
  "schema": "WLS_RELEASE_ATTESTATION/1",
  "releaseTag": "v1.0.0",
  "gitCommit": "<40-char commit SHA>",
  "archiveSha256": "f4335835837b493c21457c488cb94b4bf058e53fc7845019e8e2fb3306d4567f",
  "stewardHandle": "<handle from KEYS.md>",
  "builtOn": "YYYY-MM-DD",
  "environment": "linux-x64 / node 22.23.4 / pnpm 10.26.1",
  "signature": "<detached signature over canonical payload using key in KEYS.md>"
}
```

Both matching and divergent SHA-256 attestations are preserved publicly for transparency.
