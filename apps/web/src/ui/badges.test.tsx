import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { createTranslator } from "../i18n";
import { appCatalogs } from "../i18n/registry";
import { Chip, Classification, Layer, Severity, SlaClock, Warning } from "./badges";
import { formatSlaSpan, slaClockState } from "./sla";
import { renderUi } from "./test/render";

const NOW = Date.parse("2026-11-04T09:18:00Z");
const at = (minutes: number) => new Date(NOW + minutes * 60_000).toISOString();

describe("Severity, Classification, Layer, Warning: status in words as well as colour (ADR 0020 U1)", () => {
  it("say the severity in words next to the dot", () => {
    renderUi(
      <>
        <Severity level="critical" />
        <Severity level="high" />
        <Severity level="medium" />
        <Severity level="low" label="Risk low" />
      </>,
    );
    for (const word of ["Critical", "High", "Medium", "Risk low"]) {
      const chip = screen.getByText(word);
      const dot = chip.querySelector('[aria-hidden="true"]');
      expect(dot).not.toBeNull();
    }
  });

  it("name every classification", () => {
    renderUi(
      <>
        <Classification value="internal" />
        <Classification value="confidential" />
        <Classification value="cid" />
      </>,
    );
    for (const name of ["Internal", "Confidential", "Client data"]) {
      expect(screen.getByText(name).dataset.classification).toBeTruthy();
    }
  });

  it("name every layer next to its square", () => {
    renderUi(
      <>
        <Layer layer="bronze" />
        <Layer layer="silver" />
        <Layer layer="gold" bare />
      </>,
    );
    for (const name of ["Bronze", "Silver", "Gold"]) {
      expect(screen.getByText(name).querySelector('[aria-hidden="true"]')).not.toBeNull();
    }
  });

  it("puts ▲ before the words of a warning, and says it is one", () => {
    const { container } = renderUi(<Warning>Degraded</Warning>);
    expect(screen.getByText("Degraded")).toBeTruthy();
    expect(container.textContent).toBe("▲Warning: Degraded");
    expect(screen.getByText("▲").getAttribute("aria-hidden")).toBe("true");
  });

  it("renders a chip's tone, shape and face", () => {
    renderUi(
      <Chip tone="danger" shape="box" mono dashed>
        alerts
      </Chip>,
    );
    const chip = screen.getByText("alerts");
    expect(chip.dataset.tone).toBe("danger");
    expect(chip.dataset.shape).toBe("box");
    expect(chip.dataset.dashed).toBe("true");
    expect(chip.classList.contains("mono")).toBe(true);
  });
});

describe("SLA clock", () => {
  const t = createTranslator(appCatalogs(), "en", { strict: true });

  it("derives the state as the queue does", () => {
    expect(slaClockState({ now: NOW })).toBe("none");
    expect(slaClockState({ dueAt: at(-1), now: NOW })).toBe("breached");
    expect(slaClockState({ dueAt: at(30), breached: true, now: NOW })).toBe("breached");
    expect(slaClockState({ dueAt: at(60), now: NOW })).toBe("at_risk");
    expect(slaClockState({ dueAt: at(61), now: NOW })).toBe("running");
    expect(slaClockState({ dueAt: at(90), now: NOW, atRiskMinutes: 120 })).toBe("at_risk");
    expect(slaClockState({ dueAt: at(-10), metAt: at(-20), now: NOW })).toBe("met");
    expect(slaClockState({ dueAt: at(-20), metAt: at(-10), now: NOW })).toBe("breached");
  });

  it("formats the span as the mockup: 0 h 42, 5 h 05, 2 d", () => {
    expect(formatSlaSpan(42 * 60_000, t)).toBe("0 h 42");
    expect(formatSlaSpan(305 * 60_000, t)).toBe("5 h 05");
    expect(formatSlaSpan(-70 * 60_000, t)).toBe("1 h 10");
    expect(formatSlaSpan(2 * 24 * 60 * 60_000 + 5, t)).toBe("2 d");
  });

  it.each([
    [at(-70), undefined, "−1 h 10", "SLA breached 1 h 10 ago", "breached"],
    [at(42), undefined, "▲ 0 h 42", "SLA at risk, due in 0 h 42", "at_risk"],
    [at(305), undefined, "5 h 05", "SLA due in 5 h 05", "running"],
    [at(-30), at(-60), "met", "SLA met", "met"],
    [undefined, undefined, "none", "No SLA", "none"],
  ])("due %s, met %s: shows %s and says %s", (dueAt, metAt, shown, said, state) => {
    const { container } = renderUi(
      <SlaClock
        now={NOW}
        {...(dueAt === undefined ? {} : { dueAt })}
        {...(metAt === undefined ? {} : { metAt })}
      />,
    );
    const clock = container.firstElementChild as HTMLElement;
    expect(clock.dataset.sla).toBe(state);
    expect(clock.querySelector('[aria-hidden="true"]')?.textContent).toBe(shown);
    expect(clock.querySelector(".visually-hidden")?.textContent).toBe(said);
    expect(clock.classList.contains("mono")).toBe(true);
    if (dueAt !== undefined) expect(clock.querySelector("time")?.dateTime).toBe(dueAt);
  });

  it("takes a state the page already computed", () => {
    const { container } = renderUi(<SlaClock dueAt={at(500)} now={NOW} state="at_risk" />);
    expect((container.firstElementChild as HTMLElement).dataset.sla).toBe("at_risk");
  });
});

/**
 * The contrast of the kit's derived fills (a chip's 10 % tint, the selected row) in both
 * themes, which tokens.test.ts cannot see.
 */
const TOKENS = readFileSync(resolve(import.meta.dirname, "../styles/tokens.css"), "utf8");

function block(selector: string): Record<string, string> {
  const start = TOKENS.indexOf(`${selector} {`);
  const open = TOKENS.indexOf("{", start);
  const body = TOKENS.slice(open + 1, TOKENS.indexOf("}", open));
  return Object.fromEntries(
    [...body.matchAll(/(--color-[\w-]+):\s*(#[0-9a-f]{6})\s*;/gi)].map((m) => [m[1], m[2]]),
  );
}

const THEMES = {
  light: block(":root"),
  dark: { ...block(":root"), ...block(':root[data-theme="dark"]') },
};

function rgb(hex: string): number[] {
  return [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16));
}

/** `color-mix(in srgb, ink p%, base)`: a straight blend of the sRGB channels. */
function mix(ink: string, percent: number, base: string): string {
  const a = rgb(ink);
  const b = rgb(base);
  return `#${a
    .map((c, i) =>
      Math.round((c * percent + (b[i] ?? 0) * (100 - percent)) / 100)
        .toString(16)
        .padStart(2, "0"),
    )
    .join("")}`;
}

function luminance(hex: string): number {
  const [r = 0, g = 0, b = 0] = rgb(hex).map((v) => {
    const c = v / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrast(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return ((hi ?? 0) + 0.05) / ((lo ?? 0) + 0.05);
}

const CHIP_INKS = [
  "--color-text",
  "--color-accent",
  "--color-success",
  "--color-warning",
  "--color-danger",
  "--color-severity-critical",
  "--color-severity-high",
  "--color-severity-medium",
  "--color-severity-low",
  "--color-classification-internal",
  "--color-classification-confidential",
  "--color-classification-cid",
];

describe.each(Object.entries(THEMES))("derived fills, %s theme", (_theme, colors) => {
  const c = (name: string) => {
    const value = colors[name];
    if (value === undefined) throw new Error(`No token ${name}`);
    return value;
  };

  it.each(CHIP_INKS)("a chip in %s has 4.5:1 on its 10 %% tint of the well", (ink) => {
    expect(contrast(c(ink), mix(c(ink), 10, c("--color-well")))).toBeGreaterThanOrEqual(4.5);
  });

  it.each(["--color-layer-bronze", "--color-layer-silver", "--color-layer-gold"])(
    "the %s square has 3:1 on a neutral chip",
    (layer) => {
      const fill = mix(c("--color-text"), 10, c("--color-well"));
      expect(contrast(c(layer), fill)).toBeGreaterThanOrEqual(3);
    },
  );

  it("the selected row keeps text and links at 4.5:1", () => {
    const row = mix(c("--color-accent"), 10, c("--color-well"));
    expect(contrast(c("--color-text"), row)).toBeGreaterThanOrEqual(4.5);
    expect(contrast(c("--color-accent"), row)).toBeGreaterThanOrEqual(4.5);
  });

  it("tabs, table heads and the toggled button read at 4.5:1", () => {
    expect(contrast(c("--color-text-muted"), c("--color-surface-sunken"))).toBeGreaterThanOrEqual(
      4.5,
    );
    expect(contrast(c("--color-text"), c("--color-well"))).toBeGreaterThanOrEqual(4.5);
    expect(contrast(c("--color-text-muted"), c("--color-face"))).toBeGreaterThanOrEqual(4.5);
    expect(contrast(c("--color-on-accent"), c("--color-accent"))).toBeGreaterThanOrEqual(4.5);
    expect(contrast(c("--color-text"), c("--color-surface-hover"))).toBeGreaterThanOrEqual(4.5);
  });

  it("breadcrumbs and Browse read at 4.5:1 on the page", () => {
    expect(contrast(c("--color-text-muted"), c("--color-bg"))).toBeGreaterThanOrEqual(4.5);
    expect(contrast(c("--color-text"), c("--color-face"))).toBeGreaterThanOrEqual(4.5);
  });

  it("window controls stay 3:1 apart from the green bar", () => {
    expect(contrast(c("--color-face"), c("--color-titlebar-active"))).toBeGreaterThanOrEqual(3);
    expect(
      contrast(c("--color-focus-on-titlebar-active"), c("--color-titlebar-active")),
    ).toBeGreaterThanOrEqual(3);
  });
});
