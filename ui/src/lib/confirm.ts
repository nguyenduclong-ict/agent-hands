/**
 * In-app confirmation dialog service.
 *
 * `window.confirm()` does not block inside the Tauri WebView — it resolves
 * immediately, so destructive actions (revoking an OAuth client, rotating a
 * key, …) ran without asking. The app registers `ConfirmDialog` here instead;
 * `confirmAction()` resolves true only when the owner presses the confirm
 * button, and false on Cancel / Esc / backdrop click.
 */
export interface ConfirmOptions {
  title?: string;
  message: string;
  confirmLabel?: string;
  cancelLabel?: string;
  /** `danger` marks a destructive action (red confirm button). */
  tone?: "danger" | "default";
}

type ConfirmHandler = (options: ConfirmOptions) => Promise<boolean>;

let handler: ConfirmHandler | null = null;

/** Called once by App on mount; pass null on unmount. */
export function registerConfirmHandler(next: ConfirmHandler | null) {
  handler = next;
}

/**
 * Ask the owner to confirm an action. With no dialog mounted it resolves
 * false — a destructive action must never proceed silently.
 */
export function confirmAction(options: ConfirmOptions | string): Promise<boolean> {
  const request = typeof options === "string" ? { message: options } : options;
  if (!handler) return Promise.resolve(false);
  return handler(request);
}
