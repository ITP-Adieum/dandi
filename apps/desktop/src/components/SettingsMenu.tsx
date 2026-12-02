import { Loader2, Settings } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { menuActions, LOCALE_NAMES, SUPPORTED_LOCALES, parseLocalePreference, type Dictionary } from "../i18n";
import type { ContextMenuStatus, Locale, LocalePreference } from "../types";

interface SettingsMenuProps {
  t: Dictionary;
  locale: Locale;
  localePref: LocalePreference;
  onLocalePrefChange: (pref: LocalePreference) => void;
  contextMenu: ContextMenuStatus | null;
  contextMenuBusy: boolean;
  contextMenuError: string | null;
  onToggleContextMenu: (enabled: boolean) => void;
  /** Set where the menu needs help to be found (macOS, Windows 11). */
  onShowContextMenuGuide?: () => void;
}

export function SettingsMenu({
  t,
  locale,
  localePref,
  onLocalePrefChange,
  contextMenu,
  contextMenuBusy,
  contextMenuError,
  onToggleContextMenu,
  onShowContextMenuGuide,
}: SettingsMenuProps) {
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (event: PointerEvent) => {
      if (rootRef.current && !rootRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") setOpen(false);
    };
    document.addEventListener("pointerdown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("pointerdown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [open]);

  const showContextMenu = contextMenu !== null && contextMenu.platform !== "unsupported";
  const registered = contextMenu?.registered ?? false;
  const hint =
    contextMenu?.platform === "windows" ? t.contextMenuHintWindows : t.contextMenuHintMac;

  return (
    <div ref={rootRef} className="relative">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="inline-flex items-center rounded-md border px-2 py-1 text-xs transition-colors hover:bg-[var(--bg-hover)]"
        style={{
          borderColor: "var(--border-subtle)",
          color: "var(--text-secondary)",
        }}
        title={t.settings}
        aria-label={t.settings}
        aria-expanded={open}
        aria-haspopup="dialog"
      >
        <Settings className="h-3.5 w-3.5" />
      </button>

      {open && (
        <div
          role="dialog"
          aria-label={t.settings}
          className="absolute right-0 top-full z-50 mt-1.5 w-80 rounded-lg border p-3 shadow-lg"
          style={{
            backgroundColor: "var(--bg-elevated)",
            borderColor: "var(--border-subtle)",
          }}
        >
          <label className="flex items-center justify-between gap-3">
            <span className="text-xs font-semibold" style={{ color: "var(--text-primary)" }}>
              {t.language}
            </span>
            <select
              value={localePref}
              onChange={(event) => onLocalePrefChange(parseLocalePreference(event.target.value))}
              className="min-w-0 rounded-md border px-2 py-1 text-xs"
              style={{
                backgroundColor: "var(--bg-app)",
                borderColor: "var(--border-subtle)",
                color: "var(--text-primary)",
              }}
            >
              <option value="system">{t.languageSystem}</option>
              {SUPPORTED_LOCALES.map((locale) => (
                <option key={locale} value={locale}>
                  {LOCALE_NAMES[locale]}
                </option>
              ))}
            </select>
          </label>

          {showContextMenu && (
            <div className="mt-3 border-t pt-3" style={{ borderColor: "var(--border-subtle)" }}>
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="text-xs font-semibold" style={{ color: "var(--text-primary)" }}>
                    {t.contextMenuTitle}
                  </div>
                  <p
                    className="mt-1 text-[11px] leading-relaxed"
                    style={{ color: "var(--text-secondary)" }}
                  >
                    {hint(menuActions(locale))}
                  </p>
                </div>
                <div className="flex shrink-0 items-center gap-1.5 pt-0.5">
                  {contextMenuBusy && (
                    <Loader2
                      className="h-3.5 w-3.5 animate-spin"
                      style={{ color: "var(--text-muted)" }}
                    />
                  )}
                  <button
                    type="button"
                    role="switch"
                    aria-checked={registered}
                    aria-label={t.contextMenuTitle}
                    disabled={contextMenuBusy}
                    onClick={() => onToggleContextMenu(!registered)}
                    className="relative inline-flex h-5 w-9 items-center rounded-full transition-colors disabled:opacity-60"
                    style={{
                      backgroundColor: registered ? "var(--accent)" : "var(--border-strong)",
                    }}
                  >
                    <span
                      className="inline-block h-4 w-4 rounded-full bg-white shadow transition-transform"
                      style={{ transform: registered ? "translateX(18px)" : "translateX(2px)" }}
                    />
                  </button>
                </div>
              </div>
              <div className="mt-2 text-[11px] font-medium" style={{ color: "var(--text-muted)" }}>
                {registered ? t.contextMenuOn : t.contextMenuOff}
              </div>
              {registered && onShowContextMenuGuide && (
                <button
                  type="button"
                  onClick={() => {
                    setOpen(false);
                    onShowContextMenuGuide();
                  }}
                  className="mt-2 text-[11px] font-medium underline-offset-2 hover:underline"
                  style={{ color: "var(--accent)" }}
                >
                  {t.contextMenuHelp}
                </button>
              )}
              {contextMenuError && (
                <p className="mt-2 text-[11px] leading-relaxed" style={{ color: "var(--danger-text)" }}>
                  {t.contextMenuFailed(contextMenuError)}
                </p>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
