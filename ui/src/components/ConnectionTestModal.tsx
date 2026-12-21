import { useEffect, useRef } from "react";
import { CheckCircle2, CircleAlert, LoaderCircle, RotateCcw, X } from "lucide-react";
import type { ConnectionTestResult } from "../types";

interface ConnectionTestModalProps {
  /** Null while the test is still running. */
  result: ConnectionTestResult | null;
  running: boolean;
  onRetry: () => void;
  onClose: () => void;
}

/**
 * Result of "Test connection": every step the backend checked (tunnel mode,
 * local /health, local tools/list with auth, public hostname tools/list) with
 * its own pass/fail mark and the failure detail that names the broken layer.
 */
export default function ConnectionTestModal({ result, running, onRetry, onClose }: ConnectionTestModalProps) {
  const closeRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    const previouslyFocused = document.activeElement as HTMLElement | null;
    closeRef.current?.focus();
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.stopPropagation();
        onClose();
      }
    };
    document.addEventListener("keydown", onKeyDown);
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => {
      document.removeEventListener("keydown", onKeyDown);
      document.body.style.overflow = previousOverflow;
      previouslyFocused?.focus?.();
    };
  }, [onClose]);

  const steps = result?.steps ?? [];
  const passed = steps.filter((step) => step.ok).length;
  const tone = result ? (result.ok ? "success" : "danger") : "neutral";

  return (
    <div className="modal-backdrop" role="presentation" onClick={onClose}>
      <div
        className="modal-dialog test-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="test-connection-title"
        onClick={(event) => event.stopPropagation()}
      >
        <header className="modal-header">
          <div className="modal-title-block">
            <div className="modal-eyebrow">
              {running
                ? <span className="status-pill neutral">Testing…</span>
                : <span className={`status-pill ${tone}`}>{result?.ok ? "Passed" : "Failed"}</span>}
              {!running && steps.length ? (
                <>
                  <span className="modal-sep">·</span>
                  <span>{passed} of {steps.length} steps passed</span>
                </>
              ) : null}
            </div>
            <h2 id="test-connection-title" className="modal-title">Connection test</h2>
            <p className="modal-subtitle">Local server, authentication and the public hostname, checked in order.</p>
          </div>
          <button ref={closeRef} type="button" className="icon-button" onClick={onClose} aria-label="Close connection test">
            <X size={18} />
          </button>
        </header>

        <div className="modal-body test-steps">
          {running ? (
            <div className="modal-loading">
              <LoaderCircle size={18} className="spin" />
              Testing local server, auth and public hostname…
            </div>
          ) : steps.length ? (
            steps.map((step, index) => (
              <div className={`test-step ${step.ok ? "ok" : "fail"}`} key={`${index}-${step.step}`}>
                {step.ok ? <CheckCircle2 size={18} /> : <CircleAlert size={18} />}
                <div>
                  <strong>{step.step}</strong>
                  {step.detail ? <p>{step.detail}</p> : null}
                </div>
              </div>
            ))
          ) : (
            <div className="modal-loading">The test returned no steps.</div>
          )}
        </div>

        <footer className="modal-footer">
          <span className="modal-dim">
            {running
              ? "This can take a few seconds with the public hostname."
              : result?.ok
                ? "Everything checks out."
                : "Fix the first failing step, then test again."}
          </span>
          <div className="test-actions">
            <button type="button" className="button" onClick={onRetry} disabled={running}>
              {running ? <LoaderCircle size={14} className="spin" /> : <RotateCcw size={14} />}
              Test again
            </button>
            <button type="button" className="button primary" onClick={onClose}>Close</button>
          </div>
        </footer>
      </div>
    </div>
  );
}
