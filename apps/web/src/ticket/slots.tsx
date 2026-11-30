import { Component, createContext, useContext, type ComponentType, type ReactNode } from "react";

import type { ContextSection, Ticket } from "./types";

/**
 * Extension points of the ticket page. Other features plug in without editing this
 * folder: each may add `src/<feature>/ticketSlots.tsx` exporting `ticketSlots`.
 * See README.md, "Slots".
 *
 * - `header.actions`: buttons next to the workflow controls in the header (actions, Connect).
 * - `main.afterContext`: below the context tabs, full width of the main column (activity feed).
 * - `rail.reporting`: right rail, reporting duty card body (reporting card replaces the default).
 * - `rail.access`: right rail, privileged access card body (JIT access replaces the default).
 * - `rail.suggestedActions`: right rail, suggested actions card body (actions panel replaces
 *   the default).
 * - `rail.recentRuns`: right rail, after child tasks: the work item's recent action runs
 *   (actions feature).
 * - `rail.end`: right rail, after the built-in cards.
 */
export const SLOT_NAMES = [
  "header.actions",
  "main.afterContext",
  "rail.reporting",
  "rail.access",
  "rail.suggestedActions",
  "rail.recentRuns",
  "rail.end",
] as const;

export type SlotName = (typeof SLOT_NAMES)[number];

export interface TicketSlotProps {
  ticket: Ticket;
  /** Undefined while the context is loading or when it failed. */
  sections: readonly ContextSection[] | undefined;
}

export interface TicketSlot {
  slot: SlotName;
  /** Unique across features, for example "activity.feed". */
  id: string;
  component: ComponentType<TicketSlotProps>;
  /** Lower first; default 0. Ties keep the folder order. */
  order?: number;
  /** Hide the built-in content of this slot (only the rail cards have one). */
  replacesDefault?: boolean;
}

export interface TicketExtensions {
  slots: readonly TicketSlot[];
}

export class TicketSlotRegistryError extends Error {
  override name = "TicketSlotRegistryError";
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function isComponent(value: unknown): value is ComponentType<never> {
  return typeof value === "function" || (isObject(value) && "$$typeof" in value);
}

function readSlot(value: unknown, file: string): TicketSlot {
  if (!isObject(value)) throw new TicketSlotRegistryError(`${file}: a slot must be an object`);
  const { slot, id, component, order, replacesDefault } = value;
  if (typeof slot !== "string" || !(SLOT_NAMES as readonly string[]).includes(slot)) {
    throw new TicketSlotRegistryError(`${file}: unknown slot "${String(slot)}"`);
  }
  if (typeof id !== "string" || id === "") {
    throw new TicketSlotRegistryError(`${file}: every slot needs an id`);
  }
  if (!isComponent(component)) {
    throw new TicketSlotRegistryError(`${file}: slot "${id}" needs a component`);
  }
  if (order !== undefined && typeof order !== "number") {
    throw new TicketSlotRegistryError(`${file}: slot "${id}" has a non-numeric order`);
  }
  if (replacesDefault !== undefined && typeof replacesDefault !== "boolean") {
    throw new TicketSlotRegistryError(`${file}: slot "${id}" replacesDefault must be boolean`);
  }
  return {
    slot: slot as SlotName,
    id,
    component: component as ComponentType<TicketSlotProps>,
    ...(order === undefined ? {} : { order }),
    ...(replacesDefault === undefined ? {} : { replacesDefault }),
  };
}

/**
 * Validates and merges the `ticketSlots.tsx` modules (glob path to module namespace).
 * Throws `TicketSlotRegistryError` for a malformed module, an unknown slot name or a
 * duplicate id. Array.prototype.sort is stable, so slots of equal order keep the folder
 * order.
 */
export function collectTicketExtensions(
  modules: Readonly<Record<string, unknown>>,
): TicketExtensions {
  const slots: TicketSlot[] = [];
  const ids = new Set<string>();
  for (const file of Object.keys(modules).sort()) {
    const module = modules[file];
    if (!isObject(module) || !("ticketSlots" in module)) {
      throw new TicketSlotRegistryError(`${file} must export \`ticketSlots\``);
    }
    if (!Array.isArray(module.ticketSlots)) {
      throw new TicketSlotRegistryError(`${file}: \`ticketSlots\` must be an array`);
    }
    for (const raw of module.ticketSlots as unknown[]) {
      const slot = readSlot(raw, file);
      if (ids.has(slot.id)) {
        throw new TicketSlotRegistryError(`${file}: duplicate slot id "${slot.id}"`);
      }
      ids.add(slot.id);
      slots.push(slot);
    }
  }
  slots.sort((a, b) => (a.order ?? 0) - (b.order ?? 0));
  return { slots };
}

/** Every `src/<feature>/ticketSlots.tsx`, discovered at build time. */
export const ticketSlotModules: Readonly<Record<string, unknown>> = import.meta.glob(
  "../*/ticketSlots.tsx",
  { eager: true },
);

let discovered: TicketExtensions | undefined;

export function discoveredExtensions(): TicketExtensions {
  discovered ??= collectTicketExtensions(ticketSlotModules);
  return discovered;
}

const ExtensionsContext = createContext<TicketExtensions | undefined>(undefined);

/** Tests (and storybook-style previews) pass their own extensions. */
export function TicketExtensionsProvider(props: {
  extensions: TicketExtensions;
  children: ReactNode;
}) {
  return (
    <ExtensionsContext.Provider value={props.extensions}>
      {props.children}
    </ExtensionsContext.Provider>
  );
}

export function useTicketExtensions(): TicketExtensions {
  return useContext(ExtensionsContext) ?? discoveredExtensions();
}

/**
 * A broken contribution renders `fallback` instead of breaking the ticket (NFR-12). The
 * error is not logged here: it may contain ticket data (NFR-07, NFR-15).
 */
export class SlotBoundary extends Component<
  { fallback: ReactNode; children: ReactNode },
  { failed: boolean }
> {
  override state = { failed: false };

  static getDerivedStateFromError(): { failed: boolean } {
    return { failed: true };
  }

  override render(): ReactNode {
    return this.state.failed ? this.props.fallback : this.props.children;
  }
}

export interface SlotProps extends TicketSlotProps {
  name: SlotName;
  /** Built-in content, shown unless a contribution sets `replacesDefault`. */
  children?: ReactNode;
  /** Shown in place of a contribution that throws while rendering. */
  failed: ReactNode;
}

export function Slot({ name, ticket, sections, children, failed }: SlotProps) {
  const contributions = useTicketExtensions().slots.filter((slot) => slot.slot === name);
  const replaced = contributions.some((slot) => slot.replacesDefault === true);
  return (
    <>
      {replaced ? null : children}
      {contributions.map(({ id, component: Contribution }) => (
        <SlotBoundary key={id} fallback={failed}>
          <Contribution ticket={ticket} sections={sections} />
        </SlotBoundary>
      ))}
    </>
  );
}
