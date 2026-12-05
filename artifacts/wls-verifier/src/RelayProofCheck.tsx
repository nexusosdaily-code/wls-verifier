import { useState, type ChangeEvent } from "react";
import {
  verifySelfCustodialTx,
  verifyRelayBlock,
  detectAccidentalSecretMaterial,
  RELAY_BLOCK_SCHEMA,
  type VerifiedSelfCustodialTx,
  type VerifiedRelayBlock,
} from "../../../shared/wls-self-custodial-tx";

const MAX_UPLOAD_BYTES = 4 * 1024 * 1024;
const HEX64_RE = /^[a-f0-9]{64}$/;

export function RelayProofCheck() {
  const [rawJson, setRawJson] = useState("");
  const [expectedParent, setExpectedParent] = useState("");
  const [busy, setBusy] = useState(false);
  const [txResult, setTxResult] = useState<VerifiedSelfCustodialTx | null>(null);
  const [blockResult, setBlockResult] = useState<VerifiedRelayBlock | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function verifyText(source: string) {
    setBusy(true);
    setTxResult(null);
    setBlockResult(null);
    setError(null);
    try {
      const secretWarning = detectAccidentalSecretMaterial(source);
      if (secretWarning) {
        setRawJson("");
        throw new Error(secretWarning);
      }
      const parsed = JSON.parse(source);
      if (parsed && typeof parsed === "object" && parsed.schema === RELAY_BLOCK_SCHEMA) {
        const parentTrimmed = expectedParent.trim().toLowerCase();
        if (parentTrimmed && !HEX64_RE.test(parentTrimmed)) {
          throw new Error("Expected parent block hash must be 64 lowercase hex characters (or leave blank).");
        }
        const verified = await verifyRelayBlock(
          parsed,
          parentTrimmed ? { expectedPreviousBlockHash: parentTrimmed } : undefined,
        );
        setBlockResult(verified);
      } else {
        const verified = await verifySelfCustodialTx(parsed);
        setTxResult(verified);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not verify this envelope or sealed relay block.");
    } finally {
      setBusy(false);
    }
  }

  async function handleFilePick(e: ChangeEvent<HTMLInputElement>) {
    const file = e.currentTarget.files?.[0];
    e.currentTarget.value = "";
    if (!file) return;
    if (file.size > MAX_UPLOAD_BYTES) {
      setError("File exceeds the 4 MiB local verification limit.");
      return;
    }
    const text = await file.text();
    setRawJson(text);
    await verifyText(text);
  }

  return (
    <section
      id="relay-proof-check"
      className="mt-5 border border-card-border bg-card p-4 sm:p-5"
      aria-label="Verify self-custodial intents and sealed community relay blocks offline"
      data-testid="section-relay-proof-check"
    >
      <h2 className="font-mono text-xs uppercase tracking-widest text-muted-foreground">
        10 / Self-Custodial Intents &amp; Sealed Relay Blocks · 100% Offline
      </h2>
      <p className="mt-2 text-sm text-muted-foreground">
        Verify any device-signed <strong>WLS_SELF_CUSTODIAL_TX/1</strong> intent or hash-chained{" "}
        <strong>WLS_RELAY_BLOCK/1</strong> sealed block directly in this browser — zero network calls, zero cookies,
        zero wnsp.io dependency.
      </p>

      <div className="mt-3 space-y-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <label className="inline-flex min-h-11 cursor-pointer items-center border border-input bg-card px-4 text-sm font-medium hover:border-foreground">
            Choose JSON file (.json)
            <input
              type="file"
              accept=".json,application/json"
              onChange={(e) => void handleFilePick(e)}
              className="sr-only"
              data-testid="input-relay-proof-file"
            />
          </label>
          <button
            type="button"
            disabled={busy || !rawJson.trim()}
            onClick={() => void verifyText(rawJson)}
            data-testid="button-verify-relay-proof"
            className="min-h-11 border border-primary bg-primary px-4 text-sm font-medium text-primary-foreground hover:bg-primary/90 disabled:opacity-40"
          >
            {busy ? "Verifying…" : "Verify offline"}
          </button>
          {(rawJson || txResult || blockResult || error) && (
            <button
              type="button"
              onClick={() => {
                setRawJson("");
                setExpectedParent("");
                setTxResult(null);
                setBlockResult(null);
                setError(null);
              }}
              className="min-h-11 border border-input bg-card px-3 text-sm font-medium"
            >
              Clear
            </button>
          )}
        </div>

        <div>
          <label htmlFor="relay-parent-hash" className="block font-mono text-[11px] text-muted-foreground">
            Optional expected parent blockHash (64 hex chars — verifies chain continuity for sealed blocks)
          </label>
          <input
            id="relay-parent-hash"
            type="text"
            value={expectedParent}
            onChange={(e) => setExpectedParent(e.target.value)}
            placeholder="Leave blank, or paste 64-char parent blockHash (64 zeros for height 0)"
            className="mt-1 w-full border border-input bg-background px-2.5 py-2 font-mono text-xs"
          />
        </div>

        <textarea
          value={rawJson}
          onChange={(e) => setRawJson(e.target.value)}
          rows={4}
          data-testid="textarea-relay-proof-json"
          placeholder='Paste a WLS_SELF_CUSTODIAL_TX/1 envelope or WLS_RELAY_BLOCK/1 sealed block JSON...'
          className="w-full border border-input bg-background p-2.5 font-mono text-xs"
        />

        {txResult && (
          <div
            role="status"
            data-testid="result-relay-tx-valid"
            className="border-l-4 border-primary bg-primary/5 p-3 text-xs space-y-1"
          >
            <div className="font-semibold text-foreground">
              PASS · Valid ML-DSA-65 Self-Custodial Device Signature (Verified Offline)
            </div>
            <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 font-mono break-all">
              <dt className="text-muted-foreground">txId</dt><dd>{txResult.txId}</dd>
              <dt className="text-muted-foreground">From</dt><dd>{txResult.fromAddress}</dd>
              <dt className="text-muted-foreground">To</dt><dd>{txResult.toAddress}</dd>
              <dt className="text-muted-foreground">Kind / Amount</dt>
              <dd>{txResult.kind} · {txResult.amountSats} sats · nonce {txResult.nonce}</dd>
            </dl>
          </div>
        )}

        {blockResult && (
          <div
            role="status"
            data-testid="result-relay-block-valid"
            className="border-l-4 border-primary bg-primary/5 p-3 text-xs space-y-1"
          >
            <div className="font-semibold text-foreground">
              PASS · Valid Sealed Relay Block #{blockResult.height} (All {blockResult.txCount} Tx + Sealer Verified Offline)
            </div>
            <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 font-mono break-all">
              <dt className="text-muted-foreground">blockHash</dt><dd>{blockResult.blockHash}</dd>
              <dt className="text-muted-foreground">previousBlockHash</dt><dd>{blockResult.previousBlockHash}</dd>
              <dt className="text-muted-foreground">merkleRoot</dt><dd>{blockResult.merkleRoot}</dd>
              <dt className="text-muted-foreground">Sealer</dt><dd>{blockResult.sealerAddress}</dd>
              <dt className="text-muted-foreground">Sealed at</dt><dd>{blockResult.sealedAt}</dd>
            </dl>
          </div>
        )}

        {error && (
          <div
            role="alert"
            data-testid="result-relay-proof-error"
            className="border-l-4 border-destructive bg-destructive/5 p-3 text-xs text-destructive"
          >
            Verification failed: {error}
          </div>
        )}
      </div>
    </section>
  );
}
