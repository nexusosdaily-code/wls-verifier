#!/usr/bin/env node
/**
 * Tiny Community Relay & Independent Mempool (WLS_SELF_CUSTODIAL_TX/1)
 *
 * Designed to run on a $5 VPS, Raspberry Pi, or community laptop alongside
 * a static wls-verifier mirror — zero database, zero wnsp.io dependency,
 * zero user accounts or PII.
 *
 * Every transaction admitted to the mempool is verified locally with
 * ML-DSA-65 (NIST FIPS 204) directly against the sender's embedded public key
 * and derived wls1... address.
 */
import http from "node:http";
import { createHash } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname } from "node:path";
import { pathToFileURL } from "node:url";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

const SCHEMA = "WLS_SELF_CUSTODIAL_TX/1";
const TX_DOMAIN = "NEXUS-WLS-SELF-CUSTODIAL-TX-V1";
const ADDR_DOMAIN = "NEXUS-WLS-DEVICE-ADDR-V1:";
const SCHEME = "ML-DSA-65/FIPS-204";
const CUSTODY = "device_self_custodial";
const KINDS = new Set(["transfer_intent", "proof_anchor", "cosign_attestation", "relay_checkpoint"]);

const MAX_BODY_BYTES = 16 * 1024;
const MAX_TTL_MS = 7 * 86_400_000;
const MAX_AMOUNT_SATS = 21_000_000n * 100_000_000n;

const HEX64_RE = /^[a-f0-9]{64}$/;
const PUBKEY_HEX_RE = /^[a-f0-9]{3904}$/;
const SIG_HEX_RE = /^[a-f0-9]{6618}$/;
const DEVICE_ADDR_RE = /^wls1[a-f0-9]{40}$/;
const RECIPIENT_ADDR_RE = /^(?:wls1[a-f0-9]{40}|WLS-[A-Z0-9-]{8,64}|[a-f0-9]{32,64})$/;
const SATS_INT_RE = /^(?:0|[1-9][0-9]{0,16})$/;
const ISO_UTC_RE = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/;

const utf8 = new TextEncoder();

function ordered(value) {
  if (Array.isArray(value)) return value.map(ordered);
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value)
        .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
        .map(([k, v]) => [k, ordered(v)]),
    );
  }
  return value;
}

function canonical(value) {
  return JSON.stringify(ordered(value));
}

function sha256Hex(text) {
  return createHash("sha256").update(text).digest("hex");
}

function fromHex(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function isIsoUtc(v) {
  return typeof v === "string" && ISO_UTC_RE.test(v) && Number.isFinite(Date.parse(v)) && new Date(v).toISOString() === v;
}

export function verifyEnvelopeLocal(envelope, nowMs = Date.now()) {
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
    return { ok: false, error: "Transaction must be a JSON object." };
  }
  const { txId, signature, ...unsigned } = envelope;
  const expectedKeys = [
    "amountSats", "createdAt", "custody", "expiresAt", "fromAddress", "kind",
    "nonce", "payloadHash", "publicKey", "schema", "scheme", "toAddress",
  ].join(",");
  if (Object.keys(unsigned).sort().join(",") !== expectedKeys) {
    return { ok: false, error: "Unexpected or missing fields (only address-only fields are allowed)." };
  }
  if (unsigned.schema !== SCHEMA) return { ok: false, error: "Unsupported schema." };
  if (!KINDS.has(unsigned.kind)) return { ok: false, error: "Unsupported transaction kind." };
  if (!DEVICE_ADDR_RE.test(unsigned.fromAddress)) return { ok: false, error: "Invalid sender wls1 address." };
  if (!RECIPIENT_ADDR_RE.test(unsigned.toAddress)) return { ok: false, error: "Invalid recipient address." };
  if (!SATS_INT_RE.test(unsigned.amountSats)) return { ok: false, error: "Invalid amountSats." };
  const amount = BigInt(unsigned.amountSats);
  if (amount > MAX_AMOUNT_SATS) return { ok: false, error: "amountSats exceeds maximum limit." };
  if (unsigned.kind !== "transfer_intent" && amount !== 0n) {
    return { ok: false, error: "Non-transfer intents must set amountSats to 0." };
  }
  if (typeof unsigned.nonce !== "number" || !Number.isSafeInteger(unsigned.nonce) || unsigned.nonce < 0) {
    return { ok: false, error: "Invalid nonce." };
  }
  if (!isIsoUtc(unsigned.createdAt) || !isIsoUtc(unsigned.expiresAt)) {
    return { ok: false, error: "Invalid timestamps." };
  }
  const createdMs = Date.parse(unsigned.createdAt);
  const expiresMs = Date.parse(unsigned.expiresAt);
  if (expiresMs <= createdMs || expiresMs - createdMs > MAX_TTL_MS) {
    return { ok: false, error: "Invalid transaction TTL window." };
  }
  if (nowMs > expiresMs) return { ok: false, error: "Transaction intent has expired." };
  if (unsigned.payloadHash !== null && !HEX64_RE.test(unsigned.payloadHash)) {
    return { ok: false, error: "Invalid payloadHash." };
  }
  if (unsigned.scheme !== SCHEME || unsigned.custody !== CUSTODY) {
    return { ok: false, error: "Invalid scheme or custody declaration." };
  }
  if (!PUBKEY_HEX_RE.test(unsigned.publicKey)) return { ok: false, error: "Invalid ML-DSA-65 public key." };
  if (typeof txId !== "string" || !HEX64_RE.test(txId)) return { ok: false, error: "Invalid txId." };
  if (typeof signature !== "string" || !SIG_HEX_RE.test(signature)) return { ok: false, error: "Invalid signature format." };

  const derivedAddr = `wls1${sha256Hex(`${ADDR_DOMAIN}${unsigned.publicKey}`).slice(0, 40)}`;
  if (derivedAddr !== unsigned.fromAddress) {
    return { ok: false, error: "fromAddress does not match embedded public key." };
  }
  const canonicalPayload = canonical([TX_DOMAIN, unsigned]);
  const expectedTxId = sha256Hex(canonicalPayload);
  if (expectedTxId !== txId) {
    return { ok: false, error: "txId does not match canonical payload." };
  }
  let sigOk = false;
  try {
    sigOk = ml_dsa65.verify(fromHex(signature), utf8.encode(canonicalPayload), fromHex(unsigned.publicKey));
  } catch {
    sigOk = false;
  }
  if (!sigOk) return { ok: false, error: "ML-DSA-65 signature verification failed." };
  return { ok: true, tx: { ...unsigned, txId, signature } };
}

export function computeRoot(txIds) {
  const sorted = [...new Set(txIds)].sort();
  return sha256Hex(canonical(["NEXUS-WLS-MEMPOOL-ROOT-V1", sorted]));
}

export function createCommunityRelay(options = {}) {
  const label = String(options.label || "Community WLS Relay");
  const disclosure = String(
    options.disclosure || "Independent community relay — verifies ML-DSA-65 device signatures locally with zero wnsp.io dependency.",
  );
  const maxEntries = Number(options.maxEntries || 2000);
  const maxPerAddress = Number(options.maxPerAddress || 64);
  const dataFile = options.dataFile || null;
  const peers = Array.isArray(options.peers) ? options.peers.filter(Boolean) : [];
  const fetchImpl = options.fetchImpl || globalThis.fetch;

  /** @type {Map<string, any>} */
  const mempool = new Map();

  function pruneExpired(nowMs = Date.now()) {
    for (const [txId, entry] of mempool.entries()) {
      if (nowMs > Date.parse(entry.expiresAt)) {
        mempool.delete(txId);
      }
    }
  }

  function countForAddress(addr) {
    let n = 0;
    for (const entry of mempool.values()) {
      if (entry.fromAddress === addr) n++;
    }
    return n;
  }

  function admit(envelope, { persist = true, nowMs = Date.now() } = {}) {
    pruneExpired(nowMs);
    const check = verifyEnvelopeLocal(envelope, nowMs);
    if (!check.ok) return { admitted: false, status: 400, error: check.error };
    const tx = check.tx;
    if (mempool.has(tx.txId)) {
      return { admitted: true, duplicate: true, txId: tx.txId, mempoolRoot: computeRoot([...mempool.keys()]) };
    }
    if (mempool.size >= maxEntries) {
      return { admitted: false, status: 429, error: "Relay mempool capacity reached." };
    }
    if (countForAddress(tx.fromAddress) >= maxPerAddress) {
      return { admitted: false, status: 429, error: "Per-address mempool quota reached on this relay." };
    }
    mempool.set(tx.txId, tx);
    if (persist && dataFile) {
      mkdirSync(dirname(dataFile), { recursive: true });
      appendFileSync(dataFile, `${JSON.stringify(tx)}\n`, "utf8");
    }
    return { admitted: true, duplicate: false, txId: tx.txId, mempoolRoot: computeRoot([...mempool.keys()]) };
  }

  // Hydrate persisted JSONL on startup (re-verifying every signature!)
  if (dataFile && existsSync(dataFile)) {
    const lines = readFileSync(dataFile, "utf8").split("\n").filter(Boolean);
    for (const line of lines) {
      try {
        admit(JSON.parse(line), { persist: false });
      } catch {
        // Skip corrupted or expired lines safely
      }
    }
  }

  async function syncFromPeers(peerList = peers) {
    const summary = { peersChecked: 0, imported: 0, rejected: 0, errors: [] };
    for (const rawPeer of peerList) {
      const peer = String(rawPeer).replace(/\/+$/, "");
      summary.peersChecked++;
      try {
        const res = await fetchImpl(`${peer}/mempool`);
        if (!res.ok) {
          summary.errors.push(`${peer}: HTTP ${res.status}`);
          continue;
        }
        const body = await res.json();
        const items = Array.isArray(body?.transactions) ? body.transactions : [];
        for (const tx of items) {
          const r = admit(tx);
          if (r.admitted && !r.duplicate) summary.imported++;
          else if (!r.admitted) summary.rejected++;
        }
      } catch (err) {
        summary.errors.push(`${peer}: ${err instanceof Error ? err.message : "sync failed"}`);
      }
    }
    return { ...summary, count: mempool.size, mempoolRoot: computeRoot([...mempool.keys()]) };
  }

  function snapshot() {
    pruneExpired();
    const transactions = [...mempool.values()].sort((a, b) => a.txId.localeCompare(b.txId));
    return {
      schema: "WLS_COMMUNITY_RELAY_MEMPOOL/1",
      label,
      disclosure,
      count: transactions.length,
      mempoolRoot: computeRoot(transactions.map((t) => t.txId)),
      transactions,
    };
  }

  function readJsonBody(req) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      let total = 0;
      req.on("data", (chunk) => {
        total += chunk.length;
        if (total > MAX_BODY_BYTES) {
          reject(Object.assign(new Error("Payload too large."), { status: 413 }));
          req.destroy();
          return;
        }
        chunks.push(chunk);
      });
      req.on("end", () => {
        try {
          resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
        } catch {
          reject(Object.assign(new Error("Invalid JSON body."), { status: 400 }));
        }
      });
      req.on("error", reject);
    });
  }

  function sendJson(res, status, data) {
    const body = JSON.stringify(data);
    res.writeHead(status, {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
      "X-Content-Type-Options": "nosniff",
    });
    res.end(body);
  }

  const server = http.createServer(async (req, res) => {
    if (req.method === "OPTIONS") {
      res.writeHead(204, {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type",
      });
      res.end();
      return;
    }

    const url = new URL(req.url || "/", "http://relay.local");

    if (req.method === "GET" && url.pathname === "/health") {
      pruneExpired();
      return sendJson(res, 200, {
        status: "ok",
        label,
        disclosure,
        mempoolCount: mempool.size,
        mempoolRoot: computeRoot([...mempool.keys()]),
      });
    }

    if (req.method === "GET" && url.pathname === "/mempool") {
      return sendJson(res, 200, snapshot());
    }

    if (req.method === "GET" && url.pathname.startsWith("/mempool/tx/")) {
      pruneExpired();
      const txId = url.pathname.slice("/mempool/tx/".length).toLowerCase();
      if (!HEX64_RE.test(txId)) return sendJson(res, 400, { error: "Invalid txId." });
      const found = mempool.get(txId);
      if (!found) return sendJson(res, 404, { error: "Transaction not found in this relay mempool." });
      return sendJson(res, 200, { transaction: found, mempoolRoot: computeRoot([...mempool.keys()]) });
    }

    if (req.method === "POST" && url.pathname === "/mempool/tx") {
      try {
        const body = await readJsonBody(req);
        const result = admit(body);
        if (!result.admitted) return sendJson(res, result.status || 400, { error: result.error });
        return sendJson(res, result.duplicate ? 200 : 201, result);
      } catch (err) {
        return sendJson(res, err?.status || 400, { error: err?.message || "Bad request" });
      }
    }

    if (req.method === "POST" && url.pathname === "/mempool/sync") {
      const result = await syncFromPeers();
      return sendJson(res, 200, result);
    }

    return sendJson(res, 404, { error: "Not found" });
  });

  return { server, admit, snapshot, syncFromPeers };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const port = Number(process.env.RELAY_PORT || 8787);
  const host = process.env.RELAY_HOST || "0.0.0.0";
  const peers = (process.env.RELAY_PEERS || "").split(",").map((s) => s.trim()).filter(Boolean);
  const relay = createCommunityRelay({
    label: process.env.RELAY_LABEL || "Community WLS Relay",
    disclosure: process.env.RELAY_DISCLOSURE,
    dataFile: process.env.RELAY_DATA_FILE || "./relay-mempool.jsonl",
    peers,
  });
  relay.server.listen(port, host, () => {
    console.log(`[wls-community-relay] listening on http://${host}:${port} (${peers.length} configured peers)`);
  });
}
