import { useState } from "react";
import { ArrowRight, MousePointerClick, X } from "lucide-react";
import { toCommandError } from "../api";
import { menuActions, type Dictionary } from "../i18n";
import type { ContextMenuStatus, Locale } from "../types";
import { BrandMark } from "./BrandMark";

/** macOS 26 lists new Quick Actions switched off until they are turned on in System
 *  Settings; Windows 11 hides classic entries under "Show more options". Windows 10 shows
 *  them directly, so it gets no guide. */
export function hasContextMenuGuide(status: ContextMenuStatus | null): boolean {
  return status?.platform === "macos" || (status?.platform === "windows" && status.windows11);
}

/** The localized Shift+F10 (Mayús+F10, Maiusc+F10, …) as the Windows 11 menu shows it. */
export function showMoreOptionsShortcut(t: Dictionary): string {
  return t.menuGuideWin11.match(/\S+\+F10/)?.[0] ?? "Shift+F10";
}

interface ContextMenuGuideProps {
  t: Dictionary;
  locale: Locale;
  platform: ContextMenuStatus["platform"];
  onOpenSettings: () => Promise<void>;
  onClose: () => void;
}

export function ContextMenuGuide({
  t,
  locale,
  platform,
  onOpenSettings,
  onClose,
}: ContextMenuGuideProps) {
  const [error, setError] = useState<string | null>(null);

  const openSettings = async () => {
    setError(null);
    try {
      await onOpenSettings();
    } catch (err) {
      setError(toCommandError(err).message);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/45 p-4 backdrop-blur-[1px]"
      role="dialog"
      aria-modal="true"
      aria-label={t.contextMenuHelp}
    >
      <div
        className="w-full max-w-md rounded-xl border p-5 shadow-2xl"
        style={{
          backgroundColor: "var(--bg-elevated)",
          borderColor: "var(--border-strong)",
        }}
      >
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <MousePointerClick className="h-4 w-4" style={{ color: "var(--accent)" }} />
            <h2 className="text-sm font-semibold">{t.contextMenuHelp}</h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded p-1 hover:bg-[var(--bg-hover)]"
            style={{ color: "var(--text-muted)" }}
            aria-label={t.close}
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {platform === "macos" ? (
          <>
            <p className="mt-3 text-xs leading-relaxed" style={{ color: "var(--text-secondary)" }}>
              {t.menuGuideMacSettings}
            </p>
            <button
              type="button"
              onClick={() => void openSettings()}
              className="mt-3 rounded-md px-3.5 py-1.5 text-xs font-medium text-white hover:brightness-105"
              style={{ backgroundColor: "var(--accent)" }}
            >
              {t.menuGuideOpenSettings}
            </button>
            <p className="mt-3 text-[11px] leading-relaxed" style={{ color: "var(--text-muted)" }}>
              {t.menuGuideMacFallback}
            </p>
          </>
        ) : (
          <>
            <p className="mt-3 text-xs leading-relaxed" style={{ color: "var(--text-secondary)" }}>
              {t.menuGuideWin11}
            </p>
            <ShowMoreOptionsFigure t={t} locale={locale} />
          </>
        )}

        {error && (
          <p className="mt-3 text-[11px] leading-relaxed" style={{ color: "var(--danger-text)" }}>
            {t.menuGuideFailed(error)}
          </p>
        )}

        <div className="mt-4 flex justify-end">
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-xs font-medium hover:bg-[var(--bg-hover)]"
            style={{ borderColor: "var(--border-subtle)" }}
          >
            {t.close}
          </button>
        </div>
      </div>
    </div>
  );
}

/** Windows 11 menu → "Show more options" → classic menu with the Dandi entries. */
function ShowMoreOptionsFigure({ t, locale }: { t: Dictionary; locale: Locale }) {
  const placeholder = (width: string) => (
    <div className="h-1.5 rounded-full" style={{ width, backgroundColor: "var(--border-strong)" }} />
  );
  const panel = "flex min-w-0 flex-1 flex-col gap-2 rounded-lg border p-2.5 shadow-sm";
  const panelStyle = { backgroundColor: "var(--bg-surface)", borderColor: "var(--border-strong)" };

  return (
    <div
      role="img"
      aria-label={t.menuGuideWin11}
      className="mt-3 flex items-center gap-2 rounded-lg p-3"
      style={{ backgroundColor: "var(--bg-app)" }}
    >
      <div className={panel} style={panelStyle}>
        <div className="flex gap-1.5">
          {[0, 1, 2, 3].map((i) => (
            <div
              key={i}
              className="h-4 w-4 rounded"
              style={{ backgroundColor: "var(--border-subtle)" }}
            />
          ))}
        </div>
        {placeholder("70%")}
        {placeholder("55%")}
        <div
          className="flex flex-wrap items-center justify-between gap-1 rounded-md border px-1.5 py-1 text-[10px] font-medium leading-tight"
          style={{
            backgroundColor: "var(--accent-soft)",
            borderColor: "var(--accent-border)",
            color: "var(--text-primary)",
          }}
        >
          <span>{t.menuGuideShowMoreOptions}</span>
          <span style={{ color: "var(--text-muted)" }}>{showMoreOptionsShortcut(t)}</span>
        </div>
      </div>

      <ArrowRight className="h-4 w-4 shrink-0" style={{ color: "var(--accent)" }} />

      <div className={panel} style={panelStyle}>
        {placeholder("60%")}
        {placeholder("75%")}
        {menuActions(locale)
          .split(" · ")
          .map((action) => (
            <div
              key={action}
              className="flex items-center gap-1.5 rounded px-1 py-0.5 text-[10px] font-medium leading-tight"
              style={{ backgroundColor: "var(--accent-soft)", color: "var(--text-primary)" }}
            >
              <BrandMark size={11} className="shrink-0" />
              <span className="min-w-0">{action}</span>
            </div>
          ))}
        {placeholder("50%")}
      </div>
    </div>
  );
}
