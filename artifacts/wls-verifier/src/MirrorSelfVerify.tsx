import { useState } from "react";
import { HISTORY_DOMAIN, PINNED_GENESIS_SHA256 } from "./history-check";

const BUILD_CMD = "node scripts/wls-verifier-release/build.mjs <git-revision> release.tar";
const VERIFY_CMD = "node scripts/wls-verifier-release/check.mjs <unpacked-archive> https://<mirror-domain> https://wnsp.io";
const CADDY_CMD = "PORT=8080 bash start.sh";

function buildMirrorGuideText(origin: string): string {
  return [
    "WLS VERIFIER — COMMUNITY MIRROR & SELF-VERIFICATION GUIDE",
    "=========================================================",
    "",
    "TRUST MODEL",
    "-----------",
    "No website or domain — including wls-verify.live — is the trust anchor.",
    "The trust anchor is the reproducible release archive (release.tar) and its",
    "published SHA-256 checksum. Anyone can rebuild it from public source and",
    "host their own static or Caddy mirror.",
    "",
    `Opened from origin: ${origin}`,
    `Pinned ledger domain: ${HISTORY_DOMAIN}`,
    `Pinned genesis SHA-256: ${PINNED_GENESIS_SHA256}`,
    "",
    "1. REPRODUCE THE RELEASE ARCHIVE FROM PUBLIC SOURCE",
    "   (Linux x86-64, Node 22.23.4, pnpm 10.26.1)",
    `   ${BUILD_CMD}`,
    "   Confirm the output SHA-256 matches the published RELEASE_SHA256.",
    "",
    "2. VERIFY ANY LIVE MIRROR BYTE-FOR-BYTE",
    "   Unpack release.tar and compare every served file, CSP header, and zero-cookie rule:",
    `   ${VERIFY_CMD}`,
    "",
    "3. HOST YOUR OWN COMMUNITY MIRROR (FULL OFFLINE RELOAD, ZERO COOKIES)",
    "   Run the archive's packaged Caddy server behind HTTPS (it refuses to start if",
    "   release.tar does not match RELEASE_SHA256):",
    `   ${CADDY_CMD}`,
    "   Note: Replit Static mirrors pass byte-for-byte and zero-cookie checks, but",
    "   their wildcard CSP prevents fresh offline service-worker caching. Use Caddy",
    "   on an independent host for full offline reload.",
    "",
    "OPERATOR DISCLOSURE",
    "-------------------",
    "Always state publicly who operates your mirror. A mirror hosted in the",
    "NexusOS founder's account is a same-account mirror, not an independent",
    "operator. Treat any hosted mirror as a convenience: verify it with check.mjs",
    "or run your own copy.",
    "",
  ].join("\n");
}

function downloadTextFile(filename: string, content: string) {
  const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/**
 * Stage 4 Phase 5: Community Mirror & Self-Verify Kit.
 * Explains how anyone can independently rebuild the release archive, verify any
 * live mirror byte-for-byte, and host their own zero-cookie mirror. Zero network calls.
 */
export function MirrorSelfVerify() {
  const [copiedKey, setCopiedKey] = useState<string>("");
  const [status, setStatus] = useState<string>("");
  const origin = typeof window !== "undefined" && window.location?.origin ? window.location.origin : "local";

  async function copyCommand(key: string, text: string) {
    setStatus("");
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
        setCopiedKey(key);
        setStatus("Copied command to clipboard.");
      } else {
        setStatus("Clipboard is unavailable in this browser; select and copy the command directly.");
      }
    } catch {
      setStatus("Could not access clipboard; select and copy the command directly.");
    }
  }

  function downloadGuide() {
    downloadTextFile("wls-verifier-mirror-guide.txt", buildMirrorGuideText(origin));
    setStatus("Downloaded offline mirror verification & self-host guide.");
  }

  return (
    <section
      className="mt-5 border border-card-border bg-card p-4 sm:p-5"
      aria-label="Verify this mirror and run your own"
      data-testid="section-mirror-self-verify"
    >
      <h2 className="font-mono text-xs uppercase tracking-widest text-muted-foreground">
        08 / Verify this mirror &amp; run your own · Public self-hosting
      </h2>
      <p className="mt-2 text-sm text-muted-foreground">
        <strong>No website — including wls-verify.live — is the trust anchor.</strong> The trust anchor is the
        reproducible release archive and its published SHA-256 checksum. Anyone can rebuild this verifier from public
        source, check any live mirror byte-for-byte, and run their own zero-cookie community mirror.
      </p>

      <dl className="mt-3 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 border border-border bg-background/50 p-3 font-mono text-xs break-all">
        <dt className="text-muted-foreground">Current mirror</dt>
        <dd data-testid="mirror-current-origin">{origin}</dd>
        <dt className="text-muted-foreground">Pinned domain</dt>
        <dd>{HISTORY_DOMAIN}</dd>
        <dt className="text-muted-foreground">Pinned genesis</dt>
        <dd data-testid="mirror-pinned-genesis">{PINNED_GENESIS_SHA256}</dd>
        <dt className="text-muted-foreground">Network policy</dt>
        <dd>Zero cookies · zero uploads · connect-src &apos;none&apos;</dd>
      </dl>

      <div className="mt-3 space-y-2 text-xs">
        <div className="border border-border p-2.5 space-y-1">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-medium text-foreground">1. Rebuild the release archive from public source</span>
            <button
              type="button"
              data-testid="button-copy-build-cmd"
              onClick={() => void copyCommand("build", BUILD_CMD)}
              className="min-h-9 border border-input bg-card px-2.5 text-xs font-medium"
            >
              {copiedKey === "build" ? "Copied" : "Copy"}
            </button>
          </div>
          <pre className="overflow-x-auto bg-background/60 p-2 font-mono text-[11px]">{BUILD_CMD}</pre>
        </div>

        <div className="border border-border p-2.5 space-y-1">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-medium text-foreground">2. Check any live mirror byte-for-byte against your archive</span>
            <button
              type="button"
              data-testid="button-copy-verify-cmd"
              onClick={() => void copyCommand("verify", VERIFY_CMD)}
              className="min-h-9 border border-input bg-card px-2.5 text-xs font-medium"
            >
              {copiedKey === "verify" ? "Copied" : "Copy"}
            </button>
          </div>
          <pre className="overflow-x-auto bg-background/60 p-2 font-mono text-[11px]">{VERIFY_CMD}</pre>
        </div>

        <div className="border border-border p-2.5 space-y-1">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-medium text-foreground">3. Host your own Caddy mirror (full offline reload, zero cookies)</span>
            <button
              type="button"
              data-testid="button-copy-caddy-cmd"
              onClick={() => void copyCommand("caddy", CADDY_CMD)}
              className="min-h-9 border border-input bg-card px-2.5 text-xs font-medium"
            >
              {copiedKey === "caddy" ? "Copied" : "Copy"}
            </button>
          </div>
          <pre className="overflow-x-auto bg-background/60 p-2 font-mono text-[11px]">{CADDY_CMD}</pre>
        </div>
      </div>

      <div className="mt-3 flex flex-wrap gap-2">
        <button
          type="button"
          data-testid="button-download-mirror-guide"
          onClick={downloadGuide}
          className="min-h-11 border border-input bg-card px-4 text-sm font-medium"
        >
          Download mirror &amp; self-host guide (.txt)
        </button>
      </div>

      {status && (
        <p role="status" data-testid="status-mirror-self-verify" className="mt-2 border-l-4 border-primary bg-primary/5 p-2 text-xs">
          {status}
        </p>
      )}

      <p className="mt-3 text-xs text-muted-foreground" data-testid="text-mirror-disclosure">
        <strong>Operator disclosure:</strong> a mirror hosted under the NexusOS founder&apos;s account is a same-account
        mirror, not an independent operator. Replit Static mirrors pass byte-for-byte and zero-cookie checks, while
        independent Caddy mirrors also enable full offline reload after closing the tab.
      </p>
    </section>
  );
}
