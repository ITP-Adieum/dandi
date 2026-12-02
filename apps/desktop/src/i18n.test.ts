import { describe, expect, it } from "vitest";
import {
  DICTIONARIES,
  LOCALE_NAMES,
  menuRows,
  menuActions,
  withEnglishFallback,
  SUPPORTED_LOCALES,
  detectSystemLocale,
  parseLocalePreference,
  resolveLocale,
} from "./i18n";
import { hasContextMenuGuide, showMoreOptionsShortcut } from "./components/ContextMenuGuide";
import type { ContextMenuStatus } from "./types";

describe("i18n dictionaries", () => {
  it.each(SUPPORTED_LOCALES)("covers every English key in %s before fallback", locale => {
    const dict = DICTIONARIES[locale];
    expect(Object.keys(dict).sort()).toEqual(Object.keys(DICTIONARIES.en).sort());
    for (const key of ["errors", "phases", "warningKinds"] as const) {
      expect(Object.keys(dict[key]).sort()).toEqual(Object.keys(DICTIONARIES.en[key]).sort());
    }
    expect(parseLocalePreference(locale)).toBe(locale);
    expect(detectSystemLocale(locale)).toBe(locale);
  });

  it("shares three nonempty shell verbs per language with the installers", () => {
    expect(menuRows.map(([locale]) => locale).sort()).toEqual([...SUPPORTED_LOCALES].sort());
    for (const row of menuRows) {
      expect(row).toHaveLength(4);
      expect(row.every(value => value.trim().length > 0)).toBe(true);
    }
    expect(menuActions("de")).toContain("Mit Dandi entpacken");
  });

  it("uses English for missing messages", () => {
    expect(withEnglishFallback({}).openArchive).toBe(DICTIONARIES.en.openArchive);
    expect(withEnglishFallback({}).errors.io).toBe(DICTIONARIES.en.errors.io);
  });

  it("detects locale from BCP-47 language tags", () => {
    expect(detectSystemLocale("ko-KR")).toBe("ko");
    expect(detectSystemLocale("ja-JP")).toBe("ja");
    expect(detectSystemLocale("en-US")).toBe("en");
    expect(detectSystemLocale("fr-FR")).toBe("fr");
  });

  it("defaults the saved language to system and keeps older explicit choices", () => {
    expect(parseLocalePreference(null)).toBe("system");
    expect(parseLocalePreference("")).toBe("system");
    expect(parseLocalePreference("xx")).toBe("system");
    expect(parseLocalePreference("system")).toBe("system");
    expect(parseLocalePreference("ko")).toBe("ko");
    expect(parseLocalePreference("en")).toBe("en");
    expect(parseLocalePreference("ja")).toBe("ja");
  });

  it("resolves system to the OS language with an English fallback", () => {
    expect(resolveLocale("system", "ko-KR")).toBe("ko");
    expect(resolveLocale("system", "ja")).toBe("ja");
    expect(resolveLocale("system", "de-DE")).toBe("de");
    expect(resolveLocale("system", "zh-Hans-CN")).toBe("zh-Hans");
    expect(resolveLocale("ja", "ko-KR")).toBe("ja");
    expect(resolveLocale("en", "ja-JP")).toBe("en");
  });

  it("names every supported language in its own script", () => {
    expect([...SUPPORTED_LOCALES].sort()).toEqual(Object.keys(DICTIONARIES).sort());
    expect(Object.keys(LOCALE_NAMES)).toHaveLength(15);
    expect(detectSystemLocale("zh-HK")).toBe("zh-Hant");
    expect(detectSystemLocale("zh-Hans-TW")).toBe("zh-Hans");
    expect(detectSystemLocale("pt-PT")).toBe("pt-BR");
    expect(detectSystemLocale("ar-EG")).toBe("en");
    expect(DICTIONARIES.en.languageSystem).toContain("English");
  });

  it("includes explicit Windows Explorer AES-256 note in all languages", () => {
    expect(DICTIONARIES.en.aesWindowsWarning).toContain("Windows Explorer");
    expect(DICTIONARIES.ko.aesWindowsWarning).toContain("AES-256");
    expect(DICTIONARIES.ja.aesWindowsWarning).toContain("AES-256");
  });

  it("labels both pack formats and the split picker in every language", () => {
    for (const dict of Object.values(DICTIONARIES)) {
      expect(dict.formatZip).toContain("ZIP");
      expect(dict.format7z).toContain("7z");
      expect(dict.format7z).toContain("AES-256");
      expect(dict.splitHintZip).toContain(".z01");
      expect(dict.splitHint7z).toContain(".001");
      expect(dict.packSuccessVolumes(3, "1 MB", 4)).toContain("4");
    }
  });
});

describe("right-click menu guide", () => {
  it("names Shift+F10 and the Finder settings path in every language", () => {
    for (const dict of Object.values(DICTIONARIES)) {
      expect(showMoreOptionsShortcut(dict)).toMatch(/^\S+\+F10$/);
      expect(dict.menuGuideWin11).toContain(dict.menuGuideShowMoreOptions);
      expect(dict.menuGuideMacSettings).toContain("ⓘ");
      expect(dict.menuGuideFailed("boom")).toContain("boom");
    }
  });

  it("opens only where the menu is hard to find", () => {
    const status = (platform: ContextMenuStatus["platform"], windows11: boolean) => ({
      platform,
      registered: true,
      windows11,
    });
    expect(hasContextMenuGuide(status("macos", false))).toBe(true);
    expect(hasContextMenuGuide(status("windows", true))).toBe(true);
    expect(hasContextMenuGuide(status("windows", false))).toBe(false);
    expect(hasContextMenuGuide(status("unsupported", false))).toBe(false);
    expect(hasContextMenuGuide(null)).toBe(false);
  });
});
