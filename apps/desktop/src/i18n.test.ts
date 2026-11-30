import { describe, expect, it } from "vitest";
import {
  DICTIONARIES,
  LOCALE_NAMES,
  SUPPORTED_LOCALES,
  detectSystemLocale,
  parseLocalePreference,
  resolveLocale,
} from "./i18n";

describe("i18n dictionaries", () => {
  it("contains identical top-level keys across en, ko, and ja", () => {
    const enKeys = Object.keys(DICTIONARIES.en).sort();
    const koKeys = Object.keys(DICTIONARIES.ko).sort();
    const jaKeys = Object.keys(DICTIONARIES.ja).sort();
    expect(koKeys).toEqual(enKeys);
    expect(jaKeys).toEqual(enKeys);

    const enErrorKeys = Object.keys(DICTIONARIES.en.errors).sort();
    expect(Object.keys(DICTIONARIES.ko.errors).sort()).toEqual(enErrorKeys);
    expect(Object.keys(DICTIONARIES.ja.errors).sort()).toEqual(enErrorKeys);

    const enPhaseKeys = Object.keys(DICTIONARIES.en.phases).sort();
    expect(Object.keys(DICTIONARIES.ko.phases).sort()).toEqual(enPhaseKeys);
    expect(Object.keys(DICTIONARIES.ja.phases).sort()).toEqual(enPhaseKeys);

    const enWarningKindKeys = Object.keys(DICTIONARIES.en.warningKinds).sort();
    expect(Object.keys(DICTIONARIES.ko.warningKinds).sort()).toEqual(enWarningKindKeys);
    expect(Object.keys(DICTIONARIES.ja.warningKinds).sort()).toEqual(enWarningKindKeys);
  });

  it("detects locale from BCP-47 language tags", () => {
    expect(detectSystemLocale("ko-KR")).toBe("ko");
    expect(detectSystemLocale("ja-JP")).toBe("ja");
    expect(detectSystemLocale("en-US")).toBe("en");
    expect(detectSystemLocale("fr-FR")).toBe("en");
  });

  it("defaults the saved language to system and keeps older explicit choices", () => {
    expect(parseLocalePreference(null)).toBe("system");
    expect(parseLocalePreference("")).toBe("system");
    expect(parseLocalePreference("fr")).toBe("system");
    expect(parseLocalePreference("system")).toBe("system");
    expect(parseLocalePreference("ko")).toBe("ko");
    expect(parseLocalePreference("en")).toBe("en");
    expect(parseLocalePreference("ja")).toBe("ja");
  });

  it("resolves system to the OS language with an English fallback", () => {
    expect(resolveLocale("system", "ko-KR")).toBe("ko");
    expect(resolveLocale("system", "ja")).toBe("ja");
    expect(resolveLocale("system", "de-DE")).toBe("en");
    expect(resolveLocale("system", "zh-Hans-CN")).toBe("en");
    expect(resolveLocale("ja", "ko-KR")).toBe("ja");
    expect(resolveLocale("en", "ja-JP")).toBe("en");
  });

  it("names every supported language in its own script", () => {
    expect([...SUPPORTED_LOCALES].sort()).toEqual(Object.keys(DICTIONARIES).sort());
    expect(LOCALE_NAMES).toEqual({ en: "English", ko: "한국어", ja: "日本語" });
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
