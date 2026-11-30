import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useEffect, useId, useRef } from "react";

import { useT } from "../i18n";
import { ApiError } from "../shell/api";
import { entityKindLabel } from "../shell/GlobalSearch";
import { entityKeyOf, isEntityId } from "./drawerState";
import { EntityActions } from "./EntityActions";
import styles from "./EntityPanel.module.css";
import { FieldValue, fieldLabel, maskedAttributes } from "./FieldValue";
import { Heading, subLevel, type HeadingLevel } from "./Heading";
import { DrawerContextProvider, overlayTarget, pageTarget, type DrawerMode } from "./navigation";
import { PROVENANCE_KINDS, ProvenanceBlock } from "./ProvenanceBlock";
import { connectorsQueryOptions, entityQueryOptions, useEntityName, type Entity } from "./queries";
import { RelatedEntities } from "./RelatedEntities";
import { KindViews } from "./views";

export interface EntityPanelProps {
  entityId: string;
  mode: DrawerMode;
  /** Entities walked through before this one, oldest first. */
  trail: readonly string[];
  headingLevel: HeadingLevel;
  /** Shown as a close button (overlay only). */
  onClose?: () => void;
  titleId?: string;
}

/**
 * The drawer's content: type, title, sources, fields, provenance, actions and related
 * entities. Used by the overlay drawer (EntityDrawerHost) and the entity page. Every
 * step through the graph lands keyboard and screen reader users on the title.
 */
export function EntityPanel({
  entityId,
  mode,
  trail,
  headingLevel,
  onClose,
  titleId,
}: EntityPanelProps) {
  const t = useT();
  const fallbackTitleId = useId();
  const headingId = titleId ?? fallbackTitleId;
  const headingRef = useRef<HTMLHeadingElement>(null);
  const valid = isEntityId(entityId);
  const query = useQuery({ ...entityQueryOptions(entityId), enabled: valid });
  const entity = query.data;
  const sectionLevel = subLevel(headingLevel);

  useEffect(() => {
    headingRef.current?.focus({ preventScroll: true });
  }, [entityId]);

  let body;
  if (!valid) {
    body = <p className={styles.warning}>{t("entities.drawer.invalid")}</p>;
  } else if (query.isPending) {
    body = <p className={styles.muted}>{t("entities.drawer.loading")}</p>;
  } else if (query.isError) {
    const notFound =
      query.error instanceof ApiError && (query.error.status === 404 || query.error.status === 403);
    body = notFound ? (
      <p className={styles.warning}>{t("entities.drawer.notFound")}</p>
    ) : (
      <p className={styles.error} role="alert">
        {t("entities.drawer.error")}{" "}
        <button type="button" className={styles.textButton} onClick={() => void query.refetch()}>
          {t("common.retry")}
        </button>
      </p>
    );
  } else {
    body = <EntityBody entity={query.data} level={sectionLevel} />;
  }

  return (
    <DrawerContextProvider value={{ mode, currentId: entityId, trail }}>
      <article className={styles.panel} aria-labelledby={headingId}>
        <header className={styles.header}>
          {(trail.length > 0 || onClose !== undefined) && (
            <div className={styles.toolbar}>
              {trail.length > 0 && <BackLink mode={mode} trail={trail} />}
              {onClose !== undefined && (
                <button
                  type="button"
                  className={styles.close}
                  onClick={onClose}
                  aria-label={t("entities.drawer.close")}
                >
                  <svg aria-hidden="true" viewBox="0 0 16 16" width="16" height="16">
                    <path d="M3 3l10 10M13 3L3 13" stroke="currentColor" strokeWidth="2" />
                  </svg>
                </button>
              )}
            </div>
          )}
          <p className={styles.kindLabel}>{entityKindLabel(entity?.kind ?? entityId, t)}</p>
          <Heading
            level={headingLevel}
            id={headingId}
            ref={headingRef}
            tabIndex={-1}
            className={styles.title}
          >
            {entity?.displayName ?? entityKeyOf(entityId)}
          </Heading>
          <p className={styles.entityId}>
            <code>{entityId}</code>
          </p>
        </header>
        {body}
      </article>
    </DrawerContextProvider>
  );
}

export function BackLink({ mode, trail }: { mode: DrawerMode; trail: readonly string[] }) {
  const t = useT();
  const previous = trail[trail.length - 1] ?? "";
  const rest = trail.slice(0, -1);
  const name = useEntityName(previous) ?? entityKeyOf(previous);
  const target = mode === "overlay" ? overlayTarget(previous, rest) : pageTarget(previous, rest);
  return (
    <Link {...target} className={styles.back}>
      <svg aria-hidden="true" viewBox="0 0 16 16" width="16" height="16">
        <path d="M10 3L5 8l5 5" stroke="currentColor" strokeWidth="2" fill="none" />
      </svg>
      {t("entities.drawer.back", { name })}
    </Link>
  );
}

function EntityBody({ entity, level }: { entity: Entity; level: HeadingLevel }) {
  return (
    <>
      <Sources sources={entity.sources ?? []} level={level} />
      <KindViews
        entityId={entity.id}
        kind={entity.kind}
        attributes={entity.attributes ?? {}}
        maskedFields={entity.maskedFields ?? []}
        headingLevel={level}
      />
      <Fields
        attributes={entity.attributes ?? {}}
        masked={maskedAttributes(entity.maskedFields ?? [])}
        level={level}
      />
      {PROVENANCE_KINDS.includes(entity.kind) && (
        <ProvenanceBlock entityId={entity.id} level={level} />
      )}
      <EntityActions kind={entity.kind} level={level} />
      <RelatedEntities entityId={entity.id} level={level} />
    </>
  );
}

function Sources({ sources, level }: { sources: readonly string[]; level: HeadingLevel }) {
  const t = useT();
  const titleId = useId();
  const connectors = useQuery(connectorsQueryOptions);
  return (
    <section className={styles.section} aria-labelledby={titleId}>
      <Heading level={level} id={titleId} className={styles.sectionTitle}>
        {t("entities.sources.title")}
      </Heading>
      {sources.length === 0 ? (
        <p className={styles.muted}>{t("entities.sources.empty")}</p>
      ) : (
        <ul className={styles.sources}>
          {sources.map((source) => (
            <li key={source} className={styles.badge}>
              {connectors.data?.find((c) => c.id === source)?.product ?? source}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function Fields({
  attributes,
  masked,
  level,
}: {
  attributes: Readonly<Record<string, unknown>>;
  masked: ReadonlySet<string>;
  level: HeadingLevel;
}) {
  const t = useT();
  const titleId = useId();
  const entries = Object.entries(attributes);
  return (
    <section className={styles.section} aria-labelledby={titleId}>
      <Heading level={level} id={titleId} className={styles.sectionTitle}>
        {t("entities.fields.title")}
      </Heading>
      {entries.length === 0 ? (
        <p className={styles.muted}>{t("entities.fields.empty")}</p>
      ) : (
        <dl className={styles.fields}>
          {entries.map(([key, value]) => (
            <div key={key} className={styles.field}>
              <dt>{fieldLabel(t, key)}</dt>
              <dd>
                <FieldValue name={key} value={value} path={key} masked={masked} />
              </dd>
            </div>
          ))}
        </dl>
      )}
    </section>
  );
}
