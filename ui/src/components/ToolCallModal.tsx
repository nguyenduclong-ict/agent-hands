import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Check, ChevronDown, Copy, LoaderCircle, X } from "lucide-react";
import type { HistoryRecord } from "../types";

/** Fields already surfaced elsewhere in the modal, so not repeated in Overview. */
const META_KEYS = new Set([
  "id",
  "tool",
  "principal",
  "ts",
  "time",
  "started_at",
  "finished_at",
  "duration_ms",
  "status",
  "detail",
  "output",
  "args",
  "result",
  "error",
]);

function asText(value: unknown, fallback = "—"): string {
  if (typeof value === "string" && value.trim()) return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return fallback;
}

function humanizeKey(key: string): string {
  return key
    .replace(/[_-]+/g, " ")
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/^\w/, (c) => c.toUpperCase());
}

function statusTone(status: string): "success" | "warning" | "danger" | "neutral" {
  const value = status.toLowerCase();
  if (["ok", "success", "completed", "done"].some((x) => value.includes(x))) return "success";
  if (["error", "failed", "denied", "timeout", "killed"].some((x) => value.includes(x))) return "danger";
  if (["pending", "paused", "waiting", "running"].some((x) => value.includes(x))) return "warning";
  return "neutral";
}

function formatDuration(value: unknown): string {
  if (typeof value !== "number" || !Number.isFinite(value)) return "—";
  if (value < 1000) return `${Math.round(value)} ms`;
  if (value < 60_000) return `${(value / 1000).toFixed(2)} s`;
  return `${Math.floor(value / 60_000)}m ${Math.round((value % 60_000) / 1000)}s`;
}

/** Pretty-print JSON, but keep plain text as-is. */
function renderBody(value: unknown): { text: string; isJson: boolean } {
  if (value === null || value === undefined) return { text: "", isJson: false };
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
      try {
        return { text: JSON.stringify(JSON.parse(trimmed), null, 2), isJson: true };
      } catch {
        /* fall through to plain text */
      }
    }
    return { text: value, isJson: false };
  }
  try {
    return { text: JSON.stringify(value, null, 2), isJson: true };
  } catch {
    return { text: String(value), isJson: false };
  }
}

interface ToolCallModalProps {
  record: HistoryRecord;
  detail: Record<string, unknown> | null;
  loading: boolean;
  error?: string | null;
  onClose: () => void;
  formatAbsolute: (value: unknown) => string;
  formatRelative: (value: unknown) => string;
}

function CopyButton({ value, label = "Copy" }: { value: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  const copy = useCallback(async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      /* Clipboard unavailable; the text is still selectable. */
    }
  }, [value]);

  return (
    <button type="button" className="code-copy" onClick={() => void copy()} title={`${label} to clipboard`}>
      {copied ? <Check size={13} /> : <Copy size={13} />}
      <span>{copied ? "Copied" : label}</span>
    </button>
  );
}

/** Rendered body for a code section, with an empty state instead of a blank box. */
function CodeSection({ title, value, emptyText, defaultOpen = true }: {
  title: string;
  value: unknown;
  emptyText: string;
  defaultOpen?: boolean;
}) {
  const [open, setOpen] = useState(defaultOpen);
  const body = useMemo(() => renderBody(value), [value]);
  const isEmpty = !body.text.trim();

  return (
    <section className={`detail-section ${open ? "open" : ""}`}>
      <button type="button" className="detail-section-head" onClick={() => setOpen((v) => !v)} aria-expanded={open}>
        <ChevronDown size={15} className="detail-chevron" />
        <h3>{title}</h3>
        {!isEmpty ? <span className="detail-section-meta">{body.text.split("\n").length} lines</span> : null}
      </button>
      {open ? (
        isEmpty ? (
          <p className="detail-empty">{emptyText}</p>
        ) : (
          <div className="detail-code-wrap">
            <div className="detail-code-bar">
              <span>{body.isJson ? "JSON" : "Text"}</span>
              <CopyButton value={body.text} />
            </div>
            <pre className="detail-code">{body.text}</pre>
          </div>
        )
      ) : null}
    </section>
  );
}

export default function ToolCallModal({
  record,
  detail,
  loading,
  error: loadError,
  onClose,
  formatAbsolute,
  formatRelative,
}: ToolCallModalProps) {
  const dialogRef = useRef<HTMLDivElement>(null);
  const closeRef = useRef<HTMLButtonElement>(null);

  // Escape closes; focus moves into the dialog and returns to the trigger.
  useEffect(() => {
    const previouslyFocused = document.activeElement as HTMLElement | null;
    closeRef.current?.focus();
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.stopPropagation();
        onClose();
      }
      if (event.key === "Tab" && dialogRef.current) {
        const focusable = dialogRef.current.querySelectorAll<HTMLElement>(
          'button:not(:disabled), [href], input, select, textarea, [tabindex]:not([tabindex="-1"])',
        );
        if (!focusable.length) return;
        const first = focusable[0];
        const last = focusable[focusable.length - 1];
        if (event.shiftKey && document.activeElement === first) {
          event.preventDefault();
          last.focus();
        } else if (!event.shiftKey && document.activeElement === last) {
          event.preventDefault();
          first.focus();
        }
      }
    };
    document.addEventListener("keydown", onKeyDown);
    const { overflow } = document.body.style;
    document.body.style.overflow = "hidden";
    return () => {
      document.removeEventListener("keydown", onKeyDown);
      document.body.style.overflow = overflow;
      previouslyFocused?.focus?.();
    };
  }, [onClose]);

  const status = asText(detail?.status ?? record.status, "unknown");
  const tone = statusTone(status);

  const args = detail?.args;
  const output = detail?.output ?? detail?.stdout ?? detail?.result;
  const error = detail?.error ?? (tone === "danger" ? detail?.detail : undefined);
  const principal = asText(detail?.principal ?? record.principal, "api-key");

  // The backend sometimes copies the failure text into both `output` and
  // `error`. Showing the identical block twice only adds noise.
  const outputText = renderBody(output).text.trim();
  const errorText = renderBody(error).text.trim();
  const showError = errorText !== "" && errorText !== outputText;

  // Everything the backend returned that we did not already show above.
  const extraFields = useMemo(() => {
    if (!detail) return [] as [string, unknown][];
    return Object.entries(detail)
      .filter(([key, value]) => !META_KEYS.has(key) && value !== null && value !== "")
      .filter(([, value]) => typeof value !== "object" || Array.isArray(value))
      .slice(0, 24);
  }, [detail]);

  const timeValue = record.ts ?? record.time ?? detail?.ts;
  const rawDetail = useMemo(() => (detail ? JSON.stringify(detail, null, 2) : ""), [detail]);

  return (
    <div className="modal-backdrop" role="presentation" onClick={onClose}>
      <div
        className="modal-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="tool-call-title"
        ref={dialogRef}
        onClick={(event) => event.stopPropagation()}
      >
        <header className="modal-header">
          <div className="modal-title-block">
            <div className="modal-eyebrow">
              <span className={`status-pill ${tone}`}>{status}</span>
              <span className="modal-sep">·</span>
              <span>{principal}</span>
            </div>
            <h2 id="tool-call-title" className="modal-title">{asText(record.tool, "Tool call")}</h2>
            <p className="modal-subtitle" title={formatAbsolute(timeValue)}>
              {formatAbsolute(timeValue)} <span className="modal-dim">({formatRelative(timeValue)})</span>
            </p>
          </div>
          <button ref={closeRef} type="button" className="icon-button" onClick={onClose} aria-label="Close details">
            <X size={18} />
          </button>
        </header>

        <div className="modal-metrics">
          <div className="modal-metric">
            <span>Duration</span>
            <strong>{formatDuration(detail?.duration_ms ?? record.duration_ms)}</strong>
          </div>
          <div className="modal-metric">
            <span>Status</span>
            <strong className={`tone-${tone}`}>{status}</strong>
          </div>
          <div className="modal-metric">
            <span>Principal</span>
            <strong title={principal}>{principal}</strong>
          </div>
          <div className="modal-metric">
            <span>Call ID</span>
            <strong className="mono" title={record.id}>{record.id}</strong>
          </div>
        </div>

        <div className="modal-body">
          {loading ? (
            <div className="modal-loading">
              <LoaderCircle size={18} className="spin" />
              Loading call detail…
            </div>
          ) : loadError ? (
            <div className="modal-error" role="alert">
              <strong>Could not load this call's detail</strong>
              <span>{loadError}</span>
              <p>The row summary is still shown above. Close the dialog and select the call again to retry.</p>
            </div>
          ) : (
            <>
              <CodeSection title="Arguments" value={args} emptyText="This call recorded no arguments." />
              <CodeSection title="Output" value={output} emptyText="This call produced no captured output." />
              {showError ? <CodeSection title="Error" value={error} emptyText="No error recorded." /> : null}

              {extraFields.length ? (
                <section className="detail-section open">
                  <div className="detail-section-head static">
                    <ChevronDown size={15} className="detail-chevron" />
                    <h3>Metadata</h3>
                  </div>
                  <dl className="detail-meta-grid">
                    {extraFields.map(([key, value]) => (
                      <div key={key} className="detail-meta-item">
                        <dt>{humanizeKey(key)}</dt>
                        <dd>{typeof value === "object" ? JSON.stringify(value) : asText(value)}</dd>
                      </div>
                    ))}
                  </dl>
                </section>
              ) : null}

              <CodeSection title="Raw response" value={rawDetail} emptyText="No detail payload." defaultOpen={false} />
            </>
          )}
        </div>

        <footer className="modal-footer">
          <span className="modal-dim">Esc closes · redacted by the agent before storage</span>
          <button type="button" className="button" onClick={onClose}>Close</button>
        </footer>
      </div>
    </div>
  );
}
