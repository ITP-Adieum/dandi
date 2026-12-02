import { ArrowLeft, FolderOpen, Monitor, Moon, PackagePlus, Sun } from "lucide-react";
import type { Dictionary } from "../i18n";
import { pathBasename } from "../lib/format";
import type { ContextMenuStatus, Locale, LocalePreference, ThemePreference } from "../types";
import { BrandMark } from "./BrandMark";
import { SettingsMenu } from "./SettingsMenu";

interface TopBarProps {
  t: Dictionary;
  archivePath: string | null;
  locale: Locale;
  localePref: LocalePreference;
  theme: ThemePreference;
  busy: boolean;
  onBackHome: () => void;
  onOpenArchive: () => void;
  onCreateZip: () => void;
  onLocalePrefChange: (pref: LocalePreference) => void;
  onCycleTheme: () => void;
  contextMenu: ContextMenuStatus | null;
  contextMenuBusy: boolean;
  contextMenuError: string | null;
  onToggleContextMenu: (enabled: boolean) => void;
  onShowContextMenuGuide?: () => void;
}

export function TopBar({
  t,
  archivePath,
  locale,
  localePref,
  theme,
  busy,
  onBackHome,
  onOpenArchive,
  onCreateZip,
  onLocalePrefChange,
  onCycleTheme,
  contextMenu,
  contextMenuBusy,
  contextMenuError,
  onToggleContextMenu,
  onShowContextMenuGuide,
}: TopBarProps) {
  const themeLabel =
    theme === "system" ? t.themeSystem : theme === "light" ? t.themeLight : t.themeDark;

  return (
    <header
      className="flex h-12 shrink-0 items-center justify-between border-b px-3.5"
      style={{
        backgroundColor: "var(--bg-surface)",
        borderColor: "var(--border-subtle)",
      }}
    >
      <div className="flex min-w-0 items-center gap-2.5">
        {archivePath ? (
          <button
            type="button"
            onClick={onBackHome}
            disabled={busy}
            className="inline-flex items-center gap-1.5 rounded-md border px-2 py-1 text-xs font-medium transition-colors hover:bg-[var(--bg-hover)] disabled:opacity-50"
            style={{
              borderColor: "var(--border-subtle)",
              color: "var(--text-secondary)",
            }}
            title={t.backHome}
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            <span>{t.backHome}</span>
          </button>
        ) : (
          <div className="flex items-center gap-2">
            <BrandMark size={24} />
            <span className="text-sm font-semibold tracking-tight">{t.appName}</span>
          </div>
        )}

        {archivePath && (
          <div className="flex min-w-0 items-center gap-2 pl-1">
            <BrandMark size={18} className="shrink-0" />
            <span
              className="truncate text-sm font-semibold tracking-tight"
              title={archivePath}
            >
              {pathBasename(archivePath)}
            </span>
          </div>
        )}
      </div>

      <div className="flex shrink-0 items-center gap-2">
        <button
          type="button"
          onClick={onOpenArchive}
          disabled={busy}
          className="inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs font-medium transition-colors hover:bg-[var(--bg-hover)] disabled:opacity-50"
          style={{
            borderColor: "var(--border-subtle)",
            color: "var(--text-primary)",
          }}
        >
          <FolderOpen className="h-3.5 w-3.5" style={{ color: "var(--text-secondary)" }} />
          <span>{t.openArchive}</span>
        </button>

        <button
          type="button"
          onClick={onCreateZip}
          disabled={busy}
          className="inline-flex items-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs font-medium text-white transition-colors hover:brightness-105 disabled:opacity-50"
          style={{ backgroundColor: "var(--accent)" }}
        >
          <PackagePlus className="h-3.5 w-3.5" />
          <span>{t.createZip}</span>
        </button>

        <div
          className="mx-1 h-4 w-px"
          style={{ backgroundColor: "var(--border-subtle)" }}
        />

        <button
          type="button"
          onClick={onCycleTheme}
          className="inline-flex items-center gap-1 rounded-md border px-2 py-1 text-xs transition-colors hover:bg-[var(--bg-hover)]"
          style={{
            borderColor: "var(--border-subtle)",
            color: "var(--text-secondary)",
          }}
          title={themeLabel}
          aria-label={themeLabel}
        >
          {theme === "system" && <Monitor className="h-3.5 w-3.5" />}
          {theme === "light" && <Sun className="h-3.5 w-3.5" />}
          {theme === "dark" && <Moon className="h-3.5 w-3.5" />}
        </button>

        <SettingsMenu
          t={t}
          locale={locale}
          localePref={localePref}
          onLocalePrefChange={onLocalePrefChange}
          contextMenu={contextMenu}
          contextMenuBusy={contextMenuBusy}
          contextMenuError={contextMenuError}
          onToggleContextMenu={onToggleContextMenu}
          onShowContextMenuGuide={onShowContextMenuGuide}
        />
      </div>
    </header>
  );
}
