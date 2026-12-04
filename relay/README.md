# Tiny Community Relay (`wls-community-relay`)

Run an independent, zero-database NexusOS mempool relay on a $5 VPS, Raspberry Pi, or home server alongside your static `wls-verifier` mirror.

## What this relay does (and does not do)

- **Self-custodial verification:** Every incoming transaction (`WLS_SELF_CUSTODIAL_TX/1`) is verified locally with **ML-DSA-65 (NIST FIPS 204)** directly against the sender's embedded public key and derived `wls1…` address.
- **Zero `wnsp.io` dependency:** The relay never calls `wnsp.io` to verify a signature and never needs an operator API key or account.
- **Wallet-address-only privacy:** The schema rejects extra fields (`username`, `email`, wave addresses, notes). Only `wls1…` / wallet addresses, amounts, nonces, timestamps, optional SHA-256 `payloadHash`, public key, and signature are admitted.
- **Peer gossip without blind trust:** When syncing from peer relays (`POST /mempool/sync`), every pulled transaction is independently re-verified with ML-DSA-65 before admission.
- **Honest boundary:** This relay verifies and propagates user-signed transaction intents. It does **not** hold custodial keys or automatically debit balances on `wnsp.io`.

## Quick start (Node.js 22+)

```bash
git clone https://github.com/nexusosdaily-code/wls-verifier.git
cd wls-verifier/relay
npm install

RELAY_PORT=8787 \
RELAY_LABEL="My Community Relay" \
RELAY_DATA_FILE="./relay-mempool.jsonl" \
RELAY_PEERS="https://relay-peer-1.example.org" \
node relay.mjs
```

Put it behind Caddy, Nginx, or Cloudflare Tunnel for `https://` so phones can submit signed envelopes directly from the browser.

## Endpoints

- `GET /health` — relay status, mempool count, and deterministic `mempoolRoot`
- `GET /mempool` — sorted address-only signed envelopes + `mempoolRoot`
- `GET /mempool/tx/:txId` — single verified envelope lookup
- `POST /mempool/tx` — submit a `WLS_SELF_CUSTODIAL_TX/1` JSON envelope
- `POST /mempool/sync` — pull and independently re-verify missing envelopes from `RELAY_PEERS`
