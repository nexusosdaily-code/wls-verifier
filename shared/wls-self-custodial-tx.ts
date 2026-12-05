import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { portableCanonical, portableDigest } from "./wls-portable-proof";

/**
 * Self-Custodial Device Signing & Address-Only Transaction Envelope (v1).
 *
 * Designed for the Hybrid Phone + Tiny Community Relay architecture:
 * - Keys are generated and held strictly on the user's own device (phone/browser).
 * - Public transaction envelopes carry wallet addresses only (wls1...), never
 *   usernames, emails, wave addresses, or operator account IDs.
 * - Any independent community relay or offline verifier can verify the ML-DSA-65
 *   (NIST FIPS 204) signature without contacting or trusting wnsp.io.
 * - Signed transfer intents express user-authorized intent for relay mempools;
 *   they do NOT automatically debit custodial balances on wnsp.io.
 */

export const SELF_CUSTODIAL_TX_SCHEMA = "WLS_SELF_CUSTODIAL_TX/1" as const;
export const SELF_CUSTODIAL_TX_DOMAIN = "NEXUS-WLS-SELF-CUSTODIAL-TX-V1" as const;
export const SELF_CUSTODIAL_ADDR_DOMAIN = "NEXUS-WLS-DEVICE-ADDR-V1:" as const;
export const SELF_CUSTODIAL_SCHEME = "ML-DSA-65/FIPS-204" as const;
export const SELF_CUSTODIAL_CUSTODY = "device_self_custodial" as const;
export const SELF_CUSTODIAL_KEY_BACKUP_SCHEMA = "WLS_DEVICE_KEY_BACKUP/1" as const;
export const RELAY_BLOCK_SCHEMA = "WLS_RELAY_BLOCK/1" as const;
export const RELAY_BLOCK_DOMAIN = "NEXUS-WLS-RELAY-BLOCK-V1" as const;
export const RELAY_GENESIS_PREV_HASH = "0".repeat(64);
export const MAX_BLOCK_TXS = 500;

export const SELF_CUSTODIAL_TX_KINDS = [
  "transfer_intent",
  "proof_anchor",
  "cosign_attestation",
  "relay_checkpoint",
] as const;

export type SelfCustodialTxKind = (typeof SELF_CUSTODIAL_TX_KINDS)[number];

export const MAX_TX_ENVELOPE_BYTES = 16 * 1024;
export const MAX_TX_TTL_MS = 7 * 86_400_000; // 7 days
export const MAX_AMOUNT_SATS = 21_000_000n * 100_000_000n; // 2.1e15 sats

const HEX64_RE = /^[a-f0-9]{64}$/;
const PUBKEY_HEX_RE = /^[a-f0-9]{3904}$/;
const SECRET_KEY_HEX_RE = /^[a-f0-9]{8064}$/;
const SIG_HEX_RE = /^[a-f0-9]{6618}$/;
const DEVICE_ADDR_RE = /^wls1[a-f0-9]{40}$/;
// Accept either a self-custodial wls1... address or an existing wnsp.io address-only wallet ID (no @, no spaces, no PII)
const RECIPIENT_ADDR_RE = /^(?:wls1[a-f0-9]{40}|WLS-[A-Z0-9-]{8,64}|[a-f0-9]{32,64})$/;
const SATS_INT_RE = /^(?:0|[1-9][0-9]{0,16})$/;
const ISO_UTC_RE = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/;

const utf8 = new TextEncoder();
const utf8Dec = new TextDecoder();

export interface DeviceIdentity {
  scheme: typeof SELF_CUSTODIAL_SCHEME;
  custody: typeof SELF_CUSTODIAL_CUSTODY;
  address: string;
  signerKeyId: string;
  publicKey: string;
  secretKey: string;
  createdAt: string;
}

export interface UnsignedSelfCustodialTx {
  schema: typeof SELF_CUSTODIAL_TX_SCHEMA;
  kind: SelfCustodialTxKind;
  fromAddress: string;
  toAddress: string;
  amountSats: string;
  nonce: number;
  createdAt: string;
  expiresAt: string;
  payloadHash: string | null;
  scheme: typeof SELF_CUSTODIAL_SCHEME;
  custody: typeof SELF_CUSTODIAL_CUSTODY;
  publicKey: string;
}

export interface SignedSelfCustodialTx extends UnsignedSelfCustodialTx {
  txId: string;
  signature: string;
}

export interface VerifiedSelfCustodialTx {
  ok: true;
  txId: string;
  kind: SelfCustodialTxKind;
  fromAddress: string;
  toAddress: string;
  amountSats: string;
  nonce: number;
  signerKeyId: string;
  custody: typeof SELF_CUSTODIAL_CUSTODY;
  scheme: typeof SELF_CUSTODIAL_SCHEME;
  createdAt: string;
  expiresAt: string;
  payloadHash: string | null;
  verifiedOffline: true;
}

export interface EncryptedDeviceKeyBackup {
  schema: typeof SELF_CUSTODIAL_KEY_BACKUP_SCHEMA;
  scheme: typeof SELF_CUSTODIAL_SCHEME;
  kdf: "PBKDF2-SHA256";
  iterations: number;
  cipher: "AES-256-GCM";
  address: string;
  signerKeyId: string;
  saltHex: string;
  ivHex: string;
  ciphertextHex: string;
  createdAt: string;
}

export class SelfCustodialTxError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SelfCustodialTxError";
  }
}

function toHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function fromHex(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || !/^[a-f0-9]*$/.test(hex)) {
    throw new SelfCustodialTxError("Invalid hexadecimal encoding.");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function isIsoUtc(v: unknown): v is string {
  return (
    typeof v === "string" &&
    ISO_UTC_RE.test(v) &&
    Number.isFinite(Date.parse(v)) &&
    new Date(v).toISOString() === v
  );
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return !!v && typeof v === "object" && !Array.isArray(v);
}

/** Deterministic key fingerprint: SHA-256 of the lowercase hex ML-DSA-65 public key. */
export async function computeDeviceKeyId(publicKeyHex: string): Promise<string> {
  if (!PUBKEY_HEX_RE.test(publicKeyHex)) {
    throw new SelfCustodialTxError("Invalid ML-DSA-65 public key length or encoding.");
  }
  return portableDigest(publicKeyHex);
}

/** Deterministic address-only identifier derived strictly from the ML-DSA-65 public key. */
export async function deriveDeviceAddress(publicKeyHex: string): Promise<string> {
  if (!PUBKEY_HEX_RE.test(publicKeyHex)) {
    throw new SelfCustodialTxError("Invalid ML-DSA-65 public key length or encoding.");
  }
  const digest = await portableDigest(`${SELF_CUSTODIAL_ADDR_DOMAIN}${publicKeyHex}`);
  return `wls1${digest.slice(0, 40)}`;
}

/** Generates a brand-new post-quantum ML-DSA-65 keypair strictly on the local device. */
export async function generateDeviceIdentity(seed?: Uint8Array): Promise<DeviceIdentity> {
  let entropy: Uint8Array;
  if (seed !== undefined) {
    if (!(seed instanceof Uint8Array) || seed.length !== 32) {
      throw new SelfCustodialTxError("ML-DSA-65 seed must be exactly 32 bytes.");
    }
    entropy = seed;
  } else {
    entropy = new Uint8Array(32);
    crypto.getRandomValues(entropy);
  }
  const { publicKey, secretKey } = ml_dsa65.keygen(entropy);
  const publicKeyHex = toHex(publicKey);
  const secretKeyHex = toHex(secretKey);
  const [address, signerKeyId] = await Promise.all([
    deriveDeviceAddress(publicKeyHex),
    computeDeviceKeyId(publicKeyHex),
  ]);
  return {
    scheme: SELF_CUSTODIAL_SCHEME,
    custody: SELF_CUSTODIAL_CUSTODY,
    address,
    signerKeyId,
    publicKey: publicKeyHex,
    secretKey: secretKeyHex,
    createdAt: new Date().toISOString(),
  };
}

/** Exact canonical bytes signed by the device ML-DSA-65 secret key. */
export function txSigningBytes(unsigned: UnsignedSelfCustodialTx): Uint8Array {
  return utf8.encode(portableCanonical([SELF_CUSTODIAL_TX_DOMAIN, unsigned]));
}

/** Deterministic transaction ID (SHA-256 of canonical domain-separated unsigned payload). */
export async function computeSelfCustodialTxId(unsigned: UnsignedSelfCustodialTx): Promise<string> {
  return portableDigest(portableCanonical([SELF_CUSTODIAL_TX_DOMAIN, unsigned]));
}

/** Deterministic mempool root hash over an arbitrary set of admitted txIds. */
export async function computeMempoolRoot(txIds: readonly string[]): Promise<string> {
  const sorted = [...new Set(txIds)].sort();
  return portableDigest(portableCanonical(["NEXUS-WLS-MEMPOOL-ROOT-V1", sorted]));
}

function validateUnsignedFields(u: unknown): UnsignedSelfCustodialTx {
  if (!isPlainObject(u)) {
    throw new SelfCustodialTxError("Transaction payload must be a JSON object.");
  }
  const expectedKeys = [
    "amountSats",
    "createdAt",
    "custody",
    "expiresAt",
    "fromAddress",
    "kind",
    "nonce",
    "payloadHash",
    "publicKey",
    "schema",
    "scheme",
    "toAddress",
  ].join(",");
  if (Object.keys(u).sort().join(",") !== expectedKeys) {
    throw new SelfCustodialTxError("Transaction has unexpected or missing fields (only address-only fields are allowed).");
  }
  if (u.schema !== SELF_CUSTODIAL_TX_SCHEMA) {
    throw new SelfCustodialTxError("Unsupported transaction schema.");
  }
  if (typeof u.kind !== "string" || !(SELF_CUSTODIAL_TX_KINDS as readonly string[]).includes(u.kind)) {
    throw new SelfCustodialTxError("Unsupported transaction kind.");
  }
  if (typeof u.fromAddress !== "string" || !DEVICE_ADDR_RE.test(u.fromAddress)) {
    throw new SelfCustodialTxError("Invalid sender wls1 device address.");
  }
  if (typeof u.toAddress !== "string" || !RECIPIENT_ADDR_RE.test(u.toAddress)) {
    throw new SelfCustodialTxError("Recipient must be a valid wallet address (no names, emails, or wave addresses).");
  }
  if (typeof u.amountSats !== "string" || !SATS_INT_RE.test(u.amountSats)) {
    throw new SelfCustodialTxError("amountSats must be a non-negative integer string.");
  }
  const amount = BigInt(u.amountSats);
  if (amount > MAX_AMOUNT_SATS) {
    throw new SelfCustodialTxError("amountSats exceeds maximum protocol limit.");
  }
  if (u.kind !== "transfer_intent" && amount !== 0n) {
    throw new SelfCustodialTxError("Non-transfer intents must set amountSats to \"0\".");
  }
  if (typeof u.nonce !== "number" || !Number.isSafeInteger(u.nonce) || u.nonce < 0) {
    throw new SelfCustodialTxError("nonce must be a non-negative safe integer.");
  }
  if (!isIsoUtc(u.createdAt) || !isIsoUtc(u.expiresAt)) {
    throw new SelfCustodialTxError("createdAt and expiresAt must be canonical ISO-8601 UTC timestamps.");
  }
  const createdMs = Date.parse(u.createdAt);
  const expiresMs = Date.parse(u.expiresAt);
  if (expiresMs <= createdMs) {
    throw new SelfCustodialTxError("expiresAt must be strictly after createdAt.");
  }
  if (expiresMs - createdMs > MAX_TX_TTL_MS) {
    throw new SelfCustodialTxError("Transaction TTL cannot exceed 7 days.");
  }
  if (u.payloadHash !== null && (typeof u.payloadHash !== "string" || !HEX64_RE.test(u.payloadHash))) {
    throw new SelfCustodialTxError("payloadHash must be null or a 64-character lowercase SHA-256 hex digest.");
  }
  if (u.scheme !== SELF_CUSTODIAL_SCHEME) {
    throw new SelfCustodialTxError("Unsupported signature scheme.");
  }
  if (u.custody !== SELF_CUSTODIAL_CUSTODY) {
    throw new SelfCustodialTxError("Envelope must declare device_self_custodial custody.");
  }
  if (typeof u.publicKey !== "string" || !PUBKEY_HEX_RE.test(u.publicKey)) {
    throw new SelfCustodialTxError("Invalid ML-DSA-65 public key.");
  }
  return u as unknown as UnsignedSelfCustodialTx;
}

/** Signs a wallet-address-only transaction intent locally on the user's device. */
export async function signSelfCustodialTx(
  input: {
    kind: SelfCustodialTxKind;
    toAddress: string;
    amountSats?: string;
    nonce: number;
    payloadHash?: string | null;
    ttlSeconds?: number;
    createdAt?: string;
  },
  identity: Pick<DeviceIdentity, "address" | "publicKey" | "secretKey">,
): Promise<SignedSelfCustodialTx> {
  if (!SECRET_KEY_HEX_RE.test(identity.secretKey)) {
    throw new SelfCustodialTxError("Invalid ML-DSA-65 secret key.");
  }
  const derivedAddr = await deriveDeviceAddress(identity.publicKey);
  if (derivedAddr !== identity.address) {
    throw new SelfCustodialTxError("Device identity address does not match its public key.");
  }
  const createdAt = input.createdAt ?? new Date().toISOString();
  const ttlMs = Math.min(Math.max(60, Math.floor(input.ttlSeconds ?? 3600)), MAX_TX_TTL_MS / 1000) * 1000;
  const expiresAt = new Date(Date.parse(createdAt) + ttlMs).toISOString();

  const unsigned = validateUnsignedFields({
    schema: SELF_CUSTODIAL_TX_SCHEMA,
    kind: input.kind,
    fromAddress: derivedAddr,
    toAddress: input.toAddress.trim(),
    amountSats: input.amountSats ?? "0",
    nonce: input.nonce,
    createdAt,
    expiresAt,
    payloadHash: input.payloadHash ?? null,
    scheme: SELF_CUSTODIAL_SCHEME,
    custody: SELF_CUSTODIAL_CUSTODY,
    publicKey: identity.publicKey,
  });

  const msg = txSigningBytes(unsigned);
  const sigBytes = ml_dsa65.sign(msg, fromHex(identity.secretKey));
  const txId = await computeSelfCustodialTxId(unsigned);

  return {
    ...unsigned,
    txId,
    signature: toHex(sigBytes),
  };
}

/**
 * Verifies a self-custodial transaction envelope 100% offline.
 * Safe for both browser/phone clients and standalone community relays.
 */
export async function verifySelfCustodialTx(
  envelope: unknown,
  options?: { nowMs?: number; ignoreExpiry?: boolean },
): Promise<VerifiedSelfCustodialTx> {
  if (!isPlainObject(envelope)) {
    throw new SelfCustodialTxError("Signed envelope must be a JSON object.");
  }
  const serializedLen = utf8.encode(JSON.stringify(envelope)).length;
  if (serializedLen > MAX_TX_ENVELOPE_BYTES) {
    throw new SelfCustodialTxError("Signed transaction envelope exceeds maximum byte size.");
  }
  const { txId, signature, ...rest } = envelope;
  const unsigned = validateUnsignedFields(rest);

  if (typeof txId !== "string" || !HEX64_RE.test(txId)) {
    throw new SelfCustodialTxError("Invalid txId format.");
  }
  if (typeof signature !== "string" || !SIG_HEX_RE.test(signature)) {
    throw new SelfCustodialTxError("Invalid ML-DSA-65 signature length or encoding.");
  }

  const [derivedAddress, expectedTxId, signerKeyId] = await Promise.all([
    deriveDeviceAddress(unsigned.publicKey),
    computeSelfCustodialTxId(unsigned),
    computeDeviceKeyId(unsigned.publicKey),
  ]);

  if (derivedAddress !== unsigned.fromAddress) {
    throw new SelfCustodialTxError("fromAddress does not match the embedded ML-DSA-65 public key.");
  }
  if (expectedTxId !== txId) {
    throw new SelfCustodialTxError("txId does not match the canonical unsigned transaction payload.");
  }

  if (!options?.ignoreExpiry) {
    const now = options?.nowMs ?? Date.now();
    if (now > Date.parse(unsigned.expiresAt)) {
      throw new SelfCustodialTxError("Transaction intent has expired.");
    }
  }

  let validSig = false;
  try {
    validSig = ml_dsa65.verify(
      fromHex(signature),
      txSigningBytes(unsigned),
      fromHex(unsigned.publicKey),
    );
  } catch {
    validSig = false;
  }
  if (!validSig) {
    throw new SelfCustodialTxError("ML-DSA-65 signature verification failed.");
  }

  return {
    ok: true,
    txId,
    kind: unsigned.kind,
    fromAddress: unsigned.fromAddress,
    toAddress: unsigned.toAddress,
    amountSats: unsigned.amountSats,
    nonce: unsigned.nonce,
    signerKeyId,
    custody: SELF_CUSTODIAL_CUSTODY,
    scheme: SELF_CUSTODIAL_SCHEME,
    createdAt: unsigned.createdAt,
    expiresAt: unsigned.expiresAt,
    payloadHash: unsigned.payloadHash,
    verifiedOffline: true,
  };
}

/** Encrypts a device identity with a user passphrase (PBKDF2-SHA256 + AES-256-GCM) for local backup. */
export async function encryptDeviceKeyBackup(
  identity: DeviceIdentity,
  passphrase: string,
): Promise<EncryptedDeviceKeyBackup> {
  if (typeof passphrase !== "string" || passphrase.length < 8) {
    throw new SelfCustodialTxError("Passphrase must be at least 8 characters to protect your local key backup.");
  }
  const salt = new Uint8Array(16);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(salt);
  crypto.getRandomValues(iv);
  const iterations = 210_000;

  const baseKey = await crypto.subtle.importKey("raw", utf8.encode(passphrase), "PBKDF2", false, ["deriveKey"]);
  const aesKey = await crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"],
  );

  const plaintext = utf8.encode(JSON.stringify({
    publicKey: identity.publicKey,
    secretKey: identity.secretKey,
    createdAt: identity.createdAt,
  }));
  const cipherBuf = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, aesKey, plaintext);

  return {
    schema: SELF_CUSTODIAL_KEY_BACKUP_SCHEMA,
    scheme: SELF_CUSTODIAL_SCHEME,
    kdf: "PBKDF2-SHA256",
    iterations,
    cipher: "AES-256-GCM",
    address: identity.address,
    signerKeyId: identity.signerKeyId,
    saltHex: toHex(salt),
    ivHex: toHex(iv),
    ciphertextHex: toHex(new Uint8Array(cipherBuf)),
    createdAt: identity.createdAt,
  };
}

/** Decrypts a local .wlskey.json backup strictly on the user's device and verifies key derivation. */
export async function decryptDeviceKeyBackup(
  backup: unknown,
  passphrase: string,
): Promise<DeviceIdentity> {
  if (!isPlainObject(backup) || backup.schema !== SELF_CUSTODIAL_KEY_BACKUP_SCHEMA) {
    throw new SelfCustodialTxError("Not a supported WLS_DEVICE_KEY_BACKUP/1 file.");
  }
  if (
    backup.kdf !== "PBKDF2-SHA256" ||
    backup.cipher !== "AES-256-GCM" ||
    typeof backup.iterations !== "number" ||
    backup.iterations < 100_000 ||
    backup.iterations > 2_000_000 ||
    typeof backup.saltHex !== "string" ||
    typeof backup.ivHex !== "string" ||
    typeof backup.ciphertextHex !== "string"
  ) {
    throw new SelfCustodialTxError("Invalid key backup encryption parameters.");
  }
  const salt = fromHex(backup.saltHex);
  const iv = fromHex(backup.ivHex);
  const ciphertext = fromHex(backup.ciphertextHex);

  const baseKey = await crypto.subtle.importKey("raw", utf8.encode(passphrase), "PBKDF2", false, ["deriveKey"]);
  const aesKey = await crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: salt as BufferSource, iterations: backup.iterations, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"],
  );

  let plainBuf: ArrayBuffer;
  try {
    plainBuf = await crypto.subtle.decrypt({ name: "AES-GCM", iv: iv as BufferSource }, aesKey, ciphertext as BufferSource);
  } catch {
    throw new SelfCustodialTxError("Wrong passphrase or corrupted key backup file.");
  }

  const parsed = JSON.parse(utf8Dec.decode(new Uint8Array(plainBuf))) as {
    publicKey?: string;
    secretKey?: string;
    createdAt?: string;
  };
  if (
    typeof parsed.publicKey !== "string" ||
    !PUBKEY_HEX_RE.test(parsed.publicKey) ||
    typeof parsed.secretKey !== "string" ||
    !SECRET_KEY_HEX_RE.test(parsed.secretKey)
  ) {
    throw new SelfCustodialTxError("Decrypted key backup is malformed.");
  }
  const [address, signerKeyId] = await Promise.all([
    deriveDeviceAddress(parsed.publicKey),
    computeDeviceKeyId(parsed.publicKey),
  ]);
  if (typeof backup.address === "string" && backup.address !== address) {
    throw new SelfCustodialTxError("Restored key does not match the backup address.");
  }
  return {
    scheme: SELF_CUSTODIAL_SCHEME,
    custody: SELF_CUSTODIAL_CUSTODY,
    address,
    signerKeyId,
    publicKey: parsed.publicKey,
    secretKey: parsed.secretKey,
    createdAt: isIsoUtc(parsed.createdAt) ? parsed.createdAt : new Date().toISOString(),
  };
}

// ============================================================================
// Deterministic Relay Block Sealing & Offline Finality Verification (v1)
// ============================================================================

export interface RelayBlockHeader {
  schema: typeof RELAY_BLOCK_SCHEMA;
  height: number;
  previousBlockHash: string;
  merkleRoot: string;
  txCount: number;
  sealedAt: string;
  sealerAddress: string;
  sealerPublicKey: string;
  scheme: typeof SELF_CUSTODIAL_SCHEME;
  custody: typeof SELF_CUSTODIAL_CUSTODY;
}

export interface SignedRelayBlock extends RelayBlockHeader {
  transactions: SignedSelfCustodialTx[];
  blockHash: string;
  signature: string;
}

export interface VerifiedRelayBlock {
  ok: true;
  height: number;
  blockHash: string;
  previousBlockHash: string;
  merkleRoot: string;
  txCount: number;
  sealedAt: string;
  sealerAddress: string;
  sealerKeyId: string;
  txIds: string[];
  verifiedOffline: true;
}

export function relayBlockSigningBytes(header: RelayBlockHeader): Uint8Array {
  return utf8.encode(portableCanonical([RELAY_BLOCK_DOMAIN, header]));
}

export async function computeRelayBlockHash(header: RelayBlockHeader): Promise<string> {
  return portableDigest(portableCanonical([RELAY_BLOCK_DOMAIN, header]));
}

/**
 * Seals an ordered batch of verified WLS_SELF_CUSTODIAL_TX/1 intents into a
 * deterministic, hash-chained WLS_RELAY_BLOCK/1 signed by an ML-DSA-65 sealer key.
 */
export async function sealRelayBlock(
  params: {
    height: number;
    previousBlockHash: string;
    transactions: readonly SignedSelfCustodialTx[];
    sealedAt?: string;
  },
  sealer: DeviceIdentity,
): Promise<SignedRelayBlock> {
  if (!Number.isSafeInteger(params.height) || params.height < 0) {
    throw new SelfCustodialTxError("Block height must be a non-negative safe integer.");
  }
  if (!HEX64_RE.test(params.previousBlockHash)) {
    throw new SelfCustodialTxError("previousBlockHash must be a 64-char lowercase hex SHA-256.");
  }
  if (!Array.isArray(params.transactions) || params.transactions.length === 0) {
    throw new SelfCustodialTxError("Cannot seal an empty block (at least 1 verified transaction required).");
  }
  if (params.transactions.length > MAX_BLOCK_TXS) {
    throw new SelfCustodialTxError(`Block exceeds maximum of ${MAX_BLOCK_TXS} transactions.`);
  }
  if (!PUBKEY_HEX_RE.test(sealer.publicKey) || !SECRET_KEY_HEX_RE.test(sealer.secretKey)) {
    throw new SelfCustodialTxError("Invalid ML-DSA-65 sealer identity.");
  }
  const derivedSealerAddr = await deriveDeviceAddress(sealer.publicKey);
  if (sealer.address !== derivedSealerAddr) {
    throw new SelfCustodialTxError("Sealer address does not match its ML-DSA-65 public key.");
  }

  const seenIds = new Set<string>();
  const verifiedTxs: SignedSelfCustodialTx[] = [];
  for (const tx of params.transactions) {
    const v = await verifySelfCustodialTx(tx);
    if (seenIds.has(v.txId)) {
      throw new SelfCustodialTxError(`Duplicate transaction in block: ${v.txId}`);
    }
    seenIds.add(v.txId);
    verifiedTxs.push(tx);
  }
  // Canonical deterministic ordering by txId ascending
  verifiedTxs.sort((a, b) => (a.txId < b.txId ? -1 : a.txId > b.txId ? 1 : 0));

  const txIds = verifiedTxs.map((t) => t.txId);
  const merkleRoot = await computeMempoolRoot(txIds);
  const sealedAt = params.sealedAt ?? new Date().toISOString();
  if (!isIsoUtc(sealedAt)) {
    throw new SelfCustodialTxError("sealedAt must be a canonical ISO-8601 UTC timestamp.");
  }

  const header: RelayBlockHeader = {
    schema: RELAY_BLOCK_SCHEMA,
    height: params.height,
    previousBlockHash: params.previousBlockHash,
    merkleRoot,
    txCount: verifiedTxs.length,
    sealedAt,
    sealerAddress: derivedSealerAddr,
    sealerPublicKey: sealer.publicKey,
    scheme: SELF_CUSTODIAL_SCHEME,
    custody: SELF_CUSTODIAL_CUSTODY,
  };

  const blockHash = await computeRelayBlockHash(header);
  const sigBytes = ml_dsa65.sign(relayBlockSigningBytes(header), fromHex(sealer.secretKey));
  return {
    ...header,
    transactions: verifiedTxs,
    blockHash,
    signature: toHex(sigBytes),
  };
}

/**
 * Verifies a WLS_RELAY_BLOCK/1 completely offline:
 * - Strict schema & field whitelist
 * - Every included transaction's ML-DSA-65 signature and canonical txId
 * - Canonical ordering & deterministic merkleRoot
 * - Deterministic blockHash & previousBlockHash continuity
 * - Sealer's ML-DSA-65 signature and wls1... address binding
 */
export async function verifyRelayBlock(
  input: unknown,
  options?: { expectedPreviousBlockHash?: string; nowMs?: number },
): Promise<VerifiedRelayBlock> {
  if (!isPlainObject(input)) {
    throw new SelfCustodialTxError("Relay block must be a JSON object.");
  }
  const expectedKeys = [
    "blockHash",
    "custody",
    "height",
    "merkleRoot",
    "previousBlockHash",
    "schema",
    "scheme",
    "sealedAt",
    "sealerAddress",
    "sealerPublicKey",
    "signature",
    "transactions",
    "txCount",
  ].join(",");
  if (Object.keys(input).sort().join(",") !== expectedKeys) {
    throw new SelfCustodialTxError("Relay block has unexpected or missing fields.");
  }
  if (input.schema !== RELAY_BLOCK_SCHEMA) {
    throw new SelfCustodialTxError("Unsupported relay block schema.");
  }
  if (typeof input.height !== "number" || !Number.isSafeInteger(input.height) || input.height < 0) {
    throw new SelfCustodialTxError("Invalid block height.");
  }
  if (typeof input.previousBlockHash !== "string" || !HEX64_RE.test(input.previousBlockHash)) {
    throw new SelfCustodialTxError("Invalid previousBlockHash.");
  }
  if (
    options?.expectedPreviousBlockHash !== undefined &&
    input.previousBlockHash !== options.expectedPreviousBlockHash
  ) {
    throw new SelfCustodialTxError("Block previousBlockHash does not match expected parent block.");
  }
  if (typeof input.merkleRoot !== "string" || !HEX64_RE.test(input.merkleRoot)) {
    throw new SelfCustodialTxError("Invalid merkleRoot.");
  }
  if (!isIsoUtc(input.sealedAt)) {
    throw new SelfCustodialTxError("Invalid sealedAt timestamp.");
  }
  if (input.scheme !== SELF_CUSTODIAL_SCHEME || input.custody !== SELF_CUSTODIAL_CUSTODY) {
    throw new SelfCustodialTxError("Unsupported block signing scheme or custody.");
  }
  if (typeof input.sealerPublicKey !== "string" || !PUBKEY_HEX_RE.test(input.sealerPublicKey)) {
    throw new SelfCustodialTxError("Invalid sealer ML-DSA-65 public key.");
  }
  if (typeof input.sealerAddress !== "string" || !DEVICE_ADDR_RE.test(input.sealerAddress)) {
    throw new SelfCustodialTxError("Invalid sealer wls1 address.");
  }
  const derivedSealerAddr = await deriveDeviceAddress(input.sealerPublicKey);
  if (input.sealerAddress !== derivedSealerAddr) {
    throw new SelfCustodialTxError("sealerAddress does not match sealerPublicKey.");
  }
  if (typeof input.blockHash !== "string" || !HEX64_RE.test(input.blockHash)) {
    throw new SelfCustodialTxError("Invalid blockHash.");
  }
  if (typeof input.signature !== "string" || !SIG_HEX_RE.test(input.signature)) {
    throw new SelfCustodialTxError("Invalid ML-DSA-65 block signature encoding.");
  }
  if (!Array.isArray(input.transactions) || input.transactions.length === 0 || input.transactions.length > MAX_BLOCK_TXS) {
    throw new SelfCustodialTxError("Block must contain between 1 and 500 transactions.");
  }
  if (input.txCount !== input.transactions.length) {
    throw new SelfCustodialTxError("txCount does not match transactions length.");
  }

  const txIds: string[] = [];
  let prevId = "";
  for (const tx of input.transactions) {
    const verified = await verifySelfCustodialTx(tx, { nowMs: options?.nowMs });
    if (prevId && verified.txId <= prevId) {
      throw new SelfCustodialTxError("Block transactions must be strictly ordered by ascending txId without duplicates.");
    }
    prevId = verified.txId;
    txIds.push(verified.txId);
  }

  const expectedMerkle = await computeMempoolRoot(txIds);
  if (input.merkleRoot !== expectedMerkle) {
    throw new SelfCustodialTxError("Block merkleRoot does not match included transactions.");
  }

  const header: RelayBlockHeader = {
    schema: RELAY_BLOCK_SCHEMA,
    height: input.height,
    previousBlockHash: input.previousBlockHash,
    merkleRoot: input.merkleRoot,
    txCount: input.txCount,
    sealedAt: input.sealedAt,
    sealerAddress: input.sealerAddress,
    sealerPublicKey: input.sealerPublicKey,
    scheme: SELF_CUSTODIAL_SCHEME,
    custody: SELF_CUSTODIAL_CUSTODY,
  };

  const expectedHash = await computeRelayBlockHash(header);
  if (input.blockHash !== expectedHash) {
    throw new SelfCustodialTxError("Block blockHash does not match canonical header.");
  }

  const sigValid = ml_dsa65.verify(
    fromHex(input.signature),
    relayBlockSigningBytes(header),
    fromHex(input.sealerPublicKey),
  );
  if (!sigValid) {
    throw new SelfCustodialTxError("ML-DSA-65 block sealer signature verification failed.");
  }

  const sealerKeyId = await computeDeviceKeyId(input.sealerPublicKey);
  return {
    ok: true,
    height: header.height,
    blockHash: expectedHash,
    previousBlockHash: header.previousBlockHash,
    merkleRoot: header.merkleRoot,
    txCount: header.txCount,
    sealedAt: header.sealedAt,
    sealerAddress: header.sealerAddress,
    sealerKeyId,
    txIds,
    verifiedOffline: true,
  };
}

const PEM_PRIVATE_KEY_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/;
const NOSTR_NSEC_RE = /\bnsec1[02-9ac-hj-np-z]{58}\b/;
const BTC_WIF_UNCOMPRESSED_RE = /\b5[HJK][1-9A-HJ-NP-Za-km-z]{49}\b/;
const BTC_WIF_COMPRESSED_RE = /\b[KL][1-9A-HJ-NP-Za-km-z]{51}\b/;
const RAW_SECRET_KEY_JSON_RE = /"secretKey"\s*:\s*"[0-9a-fA-F]{32,}"/;

/**
 * Checks whether a user accidentally pasted private key material or a key backup
 * into a public form or verification box. Returns a plain-language reason if detected,
 * or null when the text looks safe. Never echoes the detected secret.
 */
export function detectAccidentalSecretMaterial(text: string): string | null {
  if (typeof text !== "string" || !text.trim()) return null;
  if (text.includes(SELF_CUSTODIAL_KEY_BACKUP_SCHEMA)) {
    return "This looks like an encrypted device key backup (.wlskey.json). Keep backups private and only use them in Restore Backup.";
  }
  if (RAW_SECRET_KEY_JSON_RE.test(text)) {
    return "This looks like a raw private key (secretKey). Never paste private keys into public forms or verifiers.";
  }
  if (PEM_PRIVATE_KEY_RE.test(text)) {
    return "This looks like a PEM private key. Never paste private keys into public forms or verifiers.";
  }
  if (NOSTR_NSEC_RE.test(text)) {
    return "This looks like a Nostr secret key (nsec). Never paste private keys into public forms or verifiers.";
  }
  if (BTC_WIF_UNCOMPRESSED_RE.test(text) || BTC_WIF_COMPRESSED_RE.test(text)) {
    return "This looks like a Bitcoin WIF private key. Never paste private keys into public forms or verifiers.";
  }
  return null;
}
