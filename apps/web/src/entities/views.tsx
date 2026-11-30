import { EntityKind, type EntityMaskedField } from "@vibesoar/contracts-ts";
import { createContext, useContext, type ComponentType, type ReactNode } from "react";

import { useT } from "../i18n";
import styles from "./EntityPanel.module.css";
import type { HeadingLevel } from "./Heading";
import { ViewBoundary } from "./ViewBoundary";

const KINDS: ReadonlySet<string> = new Set(Object.values(EntityKind));

export interface EntityViewProps {
  entityId: string;
  kind: string;
  attributes: Readonly<Record<string, unknown>>;
  /**
   * The attributes the API masked for this reader (the entity's `maskedFields`, AN-109):
   * a view shows the CID placeholder for each, decided from this list only. Absent: none.
   */
  maskedFields?: readonly EntityMaskedField[];
  /** Level of the view's section headings: the drawer's section level. */
  headingLevel: HeadingLevel;
}

export interface EntityView {
  /** Entity kinds of the contract the view is for, for example ["service"]. */
  kinds: readonly string[];
  /** Unique across features, for example "inventory.service". */
  id: string;
  component: ComponentType<EntityViewProps>;
  /** Lower first; default 0. Ties keep the folder order. */
  order?: number;
}

/**
 * Per-kind views of the entity drawer. Other features plug in without editing this
 * folder: each may add `src/<feature>/entityViews.tsx` exporting `entityViews`.
 * See README.md, "Views per kind".
 */
export interface EntityViews {
  views: readonly EntityView[];
}

export class EntityViewRegistryError extends Error {
  override name = "EntityViewRegistryError";
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function isComponent(value: unknown): value is ComponentType<never> {
  return typeof value === "function" || (isObject(value) && "$$typeof" in value);
}

function readView(value: unknown, file: string): EntityView {
  if (!isObject(value)) throw new EntityViewRegistryError(`${file}: a view must be an object`);
  const { kinds, id, component, order } = value;
  if (typeof id !== "string" || id === "") {
    throw new EntityViewRegistryError(`${file}: every view needs an id`);
  }
  if (!Array.isArray(kinds) || kinds.length === 0) {
    throw new EntityViewRegistryError(`${file}: view "${id}" needs a non-empty kinds array`);
  }
  for (const kind of kinds as unknown[]) {
    if (typeof kind !== "string" || !KINDS.has(kind)) {
      throw new EntityViewRegistryError(`${file}: view "${id}" has unknown kind "${String(kind)}"`);
    }
  }
  if (!isComponent(component)) {
    throw new EntityViewRegistryError(`${file}: view "${id}" needs a component`);
  }
  if (order !== undefined && typeof order !== "number") {
    throw new EntityViewRegistryError(`${file}: view "${id}" has a non-numeric order`);
  }
  return {
    kinds: [...(kinds as string[])],
    id,
    component: component as ComponentType<EntityViewProps>,
    ...(order === undefined ? {} : { order }),
  };
}

/**
 * Validates and merges the `entityViews.tsx` modules (glob path to module namespace).
 * Throws `EntityViewRegistryError` for a malformed module, an unknown kind or a
 * duplicate id. Array.prototype.sort is stable, so views of equal order keep the folder
 * order.
 */
export function collectEntityViews(modules: Readonly<Record<string, unknown>>): EntityViews {
  const views: EntityView[] = [];
  const ids = new Set<string>();
  for (const file of Object.keys(modules).sort()) {
    const module = modules[file];
    if (!isObject(module) || !("entityViews" in module)) {
      throw new EntityViewRegistryError(`${file} must export \`entityViews\``);
    }
    if (!Array.isArray(module.entityViews)) {
      throw new EntityViewRegistryError(`${file}: \`entityViews\` must be an array`);
    }
    for (const raw of module.entityViews as unknown[]) {
      const view = readView(raw, file);
      if (ids.has(view.id)) {
        throw new EntityViewRegistryError(`${file}: duplicate view id "${view.id}"`);
      }
      ids.add(view.id);
      views.push(view);
    }
  }
  views.sort((a, b) => (a.order ?? 0) - (b.order ?? 0));
  return { views };
}

/** Every `src/<feature>/entityViews.tsx`, discovered at build time. */
export const entityViewModules: Readonly<Record<string, unknown>> = import.meta.glob(
  "../*/entityViews.tsx",
  { eager: true },
);

let discovered: EntityViews | undefined;

/** Validated on first use, not at import: the feature modules import `../entities` too. */
export function discoveredEntityViews(): EntityViews {
  discovered ??= collectEntityViews(entityViewModules);
  return discovered;
}

const ViewsContext = createContext<EntityViews | undefined>(undefined);

/** Tests pass their own views. */
export function EntityViewsProvider(props: { views: EntityViews; children: ReactNode }) {
  return <ViewsContext.Provider value={props.views}>{props.children}</ViewsContext.Provider>;
}

export function useEntityViews(): EntityViews {
  return useContext(ViewsContext) ?? discoveredEntityViews();
}

/** The views for `kind`, each in its own error boundary (NFR-12). */
export function KindViews(props: EntityViewProps) {
  const t = useT();
  const views = useEntityViews().views.filter((view) => view.kinds.includes(props.kind));
  return (
    <>
      {views.map(({ id, component: View }) => (
        <ViewBoundary
          key={`${id}:${props.entityId}`}
          fallback={<p className={styles.error}>{t("entities.view.failed")}</p>}
        >
          <View {...props} />
        </ViewBoundary>
      ))}
    </>
  );
}
