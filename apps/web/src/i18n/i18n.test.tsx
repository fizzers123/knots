import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { en } from "./catalog/en";
import {
  appCatalogs,
  buildCatalogs,
  CORE_CATALOGS,
  createTranslator,
  I18nProvider,
  I18nRegistryError,
  MissingMessageError,
  useT,
  type Catalogs,
} from "./index";
import { featureMessageModules, featureNameFromPath } from "./registry";

const catalogs: Catalogs = {
  en: {
    "demo.hello": "Hello {name}",
    "demo.items.one": "{count} item",
    "demo.items.other": "{count} items",
    "demo.onlyEnglish": "English only",
  },
  de: { "demo.hello": "Hallo {name}" },
  fr: {},
  it: {},
};

describe("createTranslator", () => {
  it("looks up a key and fills placeholders", () => {
    expect(createTranslator(catalogs, "en")("demo.hello", { name: "R. Keller" })).toBe(
      "Hello R. Keller",
    );
  });

  it("selects plural forms from count and formats the number", () => {
    const t = createTranslator(catalogs, "en");
    expect(t("demo.items", { count: 1 })).toBe("1 item");
    expect(t("demo.items", { count: 1200 })).toBe("1,200 items");
    expect(t("demo.items", { count: 0 })).toBe("0 items");
  });

  it("uses the locale first and falls back to English", () => {
    const t = createTranslator(catalogs, "de");
    expect(t("demo.hello", { name: "A" })).toBe("Hallo A");
    expect(t("demo.onlyEnglish")).toBe("English only");
  });

  it("returns the key for a missing message outside strict mode", () => {
    expect(createTranslator(catalogs, "en")("demo.missing")).toBe("demo.missing");
    expect(createTranslator(catalogs, "en")("demo.hello")).toBe("Hello {name}");
  });

  it("throws in strict mode for a missing key or param", () => {
    const t = createTranslator(catalogs, "en", { strict: true });
    expect(() => t("demo.missing")).toThrow(MissingMessageError);
    expect(() => t("demo.hello")).toThrow(/Missing param "name"/);
  });
});

describe("core catalog", () => {
  it("has a non-empty English text for every key", () => {
    for (const [key, text] of Object.entries(en)) {
      expect(text.trim(), key).not.toBe("");
    }
  });

  it("has an `.other` form for every plural key", () => {
    for (const key of Object.keys(en).filter((k) => /\.(one|two|few|many|zero)$/.test(k))) {
      expect(Object.keys(en), key).toContain(key.replace(/\.\w+$/, ".other"));
    }
  });

  it("is prepared for German, French and Italian", () => {
    expect(Object.keys(appCatalogs()).sort()).toEqual(["de", "en", "fr", "it"]);
  });
});

describe("buildCatalogs", () => {
  const feature = (messages: unknown) => ({ "../queues/messages.ts": { messages } });

  it("merges feature messages into the core catalog", () => {
    const merged = buildCatalogs(
      CORE_CATALOGS,
      feature({ en: { "queues.title": "Queues" }, de: { "queues.title": "Warteschlangen" } }),
    );
    expect(merged.en["queues.title"]).toBe("Queues");
    expect(merged.de["queues.title"]).toBe("Warteschlangen");
    expect(merged.en["app.name"]).toBe("KNOTS");
  });

  it("derives the feature name from the file path", () => {
    expect(featureNameFromPath("../compliance/messages.ts")).toBe("compliance");
    expect(() => featureNameFromPath("../Queues/other.ts")).toThrow(I18nRegistryError);
  });

  it.each([
    ["no messages export", { "../queues/messages.ts": { other: {} } }, /must export `messages`/],
    ["no English catalog", feature({ de: {} }), /en must be an object/],
    ["a non-string text", feature({ en: { "queues.title": 3 } }), /must be a string/],
    ["a key outside the namespace", feature({ en: { "ticket.title": "x" } }), /must start/],
    ["a key without English source", feature({ en: {}, de: { "queues.x": "y" } }), /no English/],
    ["an unknown locale", feature({ en: {}, es: {} }), /unknown locale "es"/],
    [
      "a reserved folder",
      { "../shell/messages.ts": { messages: { en: { "shell.x": "x" } } } },
      /not a feature folder/,
    ],
    [
      "a key that already exists",
      { "../capability/messages.ts": { messages: { en: { "capability.detection": "x" } } } },
      /duplicate key/,
    ],
  ])("rejects %s", (_name, modules, error) => {
    expect(() => buildCatalogs(CORE_CATALOGS, modules)).toThrow(error);
  });

  it("accepts every discovered feature messages module", () => {
    for (const path of Object.keys(featureMessageModules)) {
      expect(path).toMatch(/^\.\.\/[a-z][a-z0-9-]*\/messages\.ts$/);
    }
    expect(() => buildCatalogs(CORE_CATALOGS, featureMessageModules)).not.toThrow();
  });
});

describe("I18nProvider", () => {
  function Greeting() {
    return <p>{useT()("app.name")}</p>;
  }

  it("provides t() and sets the document language", () => {
    document.documentElement.lang = "";
    render(
      <I18nProvider locale="de">
        <Greeting />
      </I18nProvider>,
    );
    expect(screen.getByText("KNOTS")).toBeTruthy();
    expect(document.documentElement.lang).toBe("de");
  });

  it("fails loudly when used without a provider", () => {
    /** React reports the render error to the console and to window.onerror; keep it quiet. */
    const quiet = vi.spyOn(console, "error").mockImplementation(() => undefined);
    const swallow = (event: ErrorEvent) => event.preventDefault();
    window.addEventListener("error", swallow);
    expect(() => render(<Greeting />)).toThrow(/I18nProvider/);
    window.removeEventListener("error", swallow);
    quiet.mockRestore();
  });
});
