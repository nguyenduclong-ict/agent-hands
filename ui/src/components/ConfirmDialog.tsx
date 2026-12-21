import { useEffect, useRef } from "react";
import { ShieldAlert } from "lucide-react";
import type { ConfirmOptions } from "../lib/confirm";

interface ConfirmDialogProps {
  request: ConfirmOptions;
  onCancel: () => void;
  onConfirm: () => void;
}

/**
 * In-app confirmation dialog (replaces window.confirm, which does not block in
 * the Tauri WebView). Focus starts on Cancel; Esc or a backdrop click cancels;
 * Tab stays inside the dialog.
 */
export default function ConfirmDialog({ request, onCancel, onConfirm }: ConfirmDialogProps) {
  const cancelRef = useRef<HTMLButtonElement>(null);
  const dialogRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const previouslyFocused = document.activeElement as HTMLElement | null;
    cancelRef.current?.focus();
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.stopPropagation();
        onCancel();
        return;
      }
      if (event.key === "Tab" && dialogRef.current) {
        const focusable = dialogRef.current.querySelectorAll<HTMLElement>(
          'button:not(:disabled), [tabindex]:not([tabindex="-1"])',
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
    return () => {
      document.removeEventListener("keydown", onKeyDown);
      previouslyFocused?.focus?.();
    };
  }, [onCancel]);

  const danger = request.tone === "danger";

  return (
    <div className="modal-backdrop confirm-backdrop" role="presentation" onClick={onCancel}>
      <div
        className="modal-dialog confirm-dialog"
        role="alertdialog"
        aria-modal="true"
        aria-labelledby="confirm-title"
        aria-describedby="confirm-message"
        ref={dialogRef}
        onClick={(event) => event.stopPropagation()}
      >
        <header className="modal-header">
          <div className="modal-title-block">
            {danger ? (
              <div className="modal-eyebrow">
                <ShieldAlert size={14} className="confirm-danger-icon" />
                <span>Confirm destructive action</span>
              </div>
            ) : null}
            <h2 id="confirm-title" className="modal-title">{request.title ?? "Confirm"}</h2>
          </div>
        </header>
        <div className="modal-body">
          <p id="confirm-message" className="confirm-message">{request.message}</p>
        </div>
        <footer className="modal-footer">
          <span className="modal-dim">Esc to cancel</span>
          <div className="test-actions">
            <button ref={cancelRef} type="button" className="button" onClick={onCancel}>
              {request.cancelLabel ?? "Cancel"}
            </button>
            <button
              type="button"
              className={`button ${danger ? "confirm-danger" : "primary"}`}
              onClick={onConfirm}
            >
              {request.confirmLabel ?? "Confirm"}
            </button>
          </div>
        </footer>
      </div>
    </div>
  );
}
