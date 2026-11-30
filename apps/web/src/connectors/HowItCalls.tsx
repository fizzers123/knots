import { Link } from "@tanstack/react-router";
import { useId } from "react";

import { useT, type Translate } from "../i18n";
import type { ConnectorDocument } from "./api";
import type { CompiledView, PagingView, RequestView } from "./compiled";
import { css, styles } from "./parts";
import { connectorRoutePaths } from "./paths";

export function pagingText(t: Translate, paging: PagingView): string {
  if (paging.strategy === "next_link") {
    return paging.keep.length === 0
      ? t("connectors.paging.next_link")
      : t("connectors.paging.nextLinkKeep", { keep: paging.keep.join(", ") });
  }
  if (paging.strategy === "skip_top") {
    return t("connectors.paging.skipTop", { skip: paging.skip, top: paging.top });
  }
  return t("connectors.paging.none");
}

/** `GET …/alerts_v2`: the method and the path template below the base path. */
export function requestLine(request: Pick<RequestView, "method" | "path">): string {
  return `${request.method} …${request.path}`;
}

function responseText(t: Translate, request: RequestView): string {
  const response = request.response;
  if (response.kind === "envelope") {
    return response.nextLinkField === undefined
      ? t("connectors.response.list", { items: response.itemsField })
      : t("connectors.response.listNext", {
          items: response.itemsField,
          next: response.nextLinkField,
        });
  }
  if (response.kind === "model") return t("connectors.response.model", { model: response.model });
  return t("connectors.none");
}

function idempotencyText(t: Translate, request: RequestView): string {
  const carriage = request.idempotency;
  if (carriage.kind === "header") {
    return t("connectors.idempotency.header", { header: carriage.header });
  }
  if (carriage.kind === "body") {
    return t("connectors.idempotency.body", { pointer: carriage.pointer });
  }
  return t("connectors.idempotency.none");
}

function RequestsTable({ view }: { view: CompiledView }) {
  const t = useT();
  if (view.requests.length === 0) {
    return <p className={styles.muted}>{t("connectors.calls.noRequests")}</p>;
  }
  return (
    <div className={styles.tableWrap}>
      <table className={styles.table}>
        <caption className={styles.caption}>{t("connectors.calls.requestsCaption")}</caption>
        <thead>
          <tr>
            <th scope="col">{t("connectors.calls.request")}</th>
            <th scope="col">{t("connectors.calls.call")}</th>
            <th scope="col">{t("connectors.calls.effect")}</th>
            <th scope="col">{t("connectors.calls.paging")}</th>
            <th scope="col">{t("connectors.calls.query")}</th>
            <th scope="col">{t("connectors.calls.response")}</th>
            <th scope="col">{t("connectors.calls.idempotency")}</th>
            <th scope="col">{t("connectors.calls.usedBy")}</th>
          </tr>
        </thead>
        <tbody>
          {view.requests.map((request) => (
            <tr key={request.name} data-request={request.name}>
              <th scope="row" className={css.requestName}>
                {request.name}
              </th>
              <td>
                <code className={styles.mono}>{requestLine(request)}</code>
                {request.body.kind === "fields" ? (
                  <span className={styles.muted}>
                    {" "}
                    {t("connectors.calls.bodyFields", { fields: request.body.fields.join(", ") })}
                  </span>
                ) : null}
                {request.body.kind === "template" ? (
                  <span className={styles.muted}> {t("connectors.calls.bodyTemplate")}</span>
                ) : null}
              </td>
              <td>
                <span
                  className={`${styles.badge} ${request.effect === "write" ? styles.badgeWarning : styles.badgeNeutral}`}
                >
                  {t(`connectors.effect.${request.effect}`)}
                </span>
                {request.nativeDryRun ? (
                  <span className={styles.muted}> {t("connectors.calls.nativeDryRun")}</span>
                ) : null}
              </td>
              <td>{pagingText(t, request.paging)}</td>
              <td>
                {request.query.length === 0 ? (
                  <span className={styles.muted}>{t("connectors.none")}</span>
                ) : (
                  <ul className={styles.list}>
                    {request.query.map((param) => (
                      <li key={param.name} className={styles.mono}>
                        {param.name}={param.template}
                      </li>
                    ))}
                  </ul>
                )}
              </td>
              <td>{responseText(t, request)}</td>
              <td>{idempotencyText(t, request)}</td>
              <td className={styles.mono}>
                {request.usedBy.length === 0 ? t("connectors.none") : request.usedBy.join(", ")}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function MappingTables({ view }: { view: CompiledView }) {
  const t = useT();
  if (view.records.length === 0) return null;
  return (
    <>
      {view.records.map((record) => (
        <div key={`${record.of}:${record.request}`} className={styles.tableWrap}>
          <table className={styles.table}>
            <caption className={styles.caption}>
              {t(`connectors.mapping.caption.${record.of}`, { request: record.request })}
            </caption>
            <thead>
              <tr>
                <th scope="col">{t("connectors.mapping.field")}</th>
                <th scope="col">{t("connectors.mapping.from")}</th>
              </tr>
            </thead>
            <tbody>
              {record.fields.map((field) => (
                <tr key={field.field}>
                  <th scope="row" className={styles.mono}>
                    {field.field}
                  </th>
                  <td>
                    {field.kind === "pointer" ? (
                      <code className={styles.mono}>
                        {field.pointer === "" ? "/" : field.pointer}
                      </code>
                    ) : null}
                    {field.kind === "from" ? (
                      <>
                        <code className={styles.mono}>
                          {field.pointer === "" ? "/" : field.pointer}
                        </code>{" "}
                        <span className={styles.muted}>
                          {field.drop.length === 0
                            ? t("connectors.mapping.whole")
                            : t("connectors.mapping.without", { drop: field.drop.join(", ") })}
                        </span>
                      </>
                    ) : null}
                    {field.kind === "const" ? (
                      <span className={styles.muted}>{t("connectors.mapping.const")}</span>
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ))}
    </>
  );
}

function ActionsTable({ view, connectorId }: { view: CompiledView; connectorId: string }) {
  const t = useT();
  if (view.actions.length === 0 && view.queries.length === 0) return null;
  return (
    <>
      {view.actions.length > 0 ? (
        <div className={styles.tableWrap}>
          <table className={styles.table}>
            <caption className={styles.caption}>{t("connectors.calls.actionsCaption")}</caption>
            <thead>
              <tr>
                <th scope="col">{t("connectors.action.id")}</th>
                <th scope="col">{t("connectors.action.implementation")}</th>
                <th scope="col">{t("connectors.calls.request")}</th>
                <th scope="col">{t("connectors.action.dryRun")}</th>
                <th scope="col">{t("connectors.action.overrides")}</th>
              </tr>
            </thead>
            <tbody>
              {view.actions.map((action) => (
                <tr key={action.actionId} data-action={action.actionId}>
                  <th scope="row">
                    <Link
                      to={connectorRoutePaths.action}
                      params={{ connectorId, actionId: action.actionId }}
                    >
                      <code className={styles.mono}>{action.actionId}</code>
                    </Link>
                  </th>
                  <td>
                    {t(`connectors.implementation.${action.kind}`)}
                    {action.script !== undefined ? (
                      <>
                        {" "}
                        <code className={styles.mono}>{action.script}</code>
                      </>
                    ) : null}
                  </td>
                  <td className={styles.mono}>{action.requests.join(", ")}</td>
                  <td>
                    {action.dryRunMode === undefined
                      ? t("connectors.none")
                      : t(`connectors.dryRun.${action.dryRunMode}`)}
                  </td>
                  <td>
                    {[
                      action.riskClass === undefined
                        ? undefined
                        : t("connectors.action.riskOverride", { risk: action.riskClass }),
                      action.blastRadiusLimit === undefined
                        ? undefined
                        : t("connectors.action.blastOverride", { limit: action.blastRadiusLimit }),
                      action.timeoutSeconds === undefined
                        ? undefined
                        : t("connectors.action.timeoutOverride", {
                            seconds: action.timeoutSeconds,
                          }),
                    ]
                      .filter((part): part is string => part !== undefined)
                      .join(", ") || t("connectors.action.kindDefaults")}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
      {view.queries.length > 0 ? (
        <div className={styles.tableWrap}>
          <table className={styles.table}>
            <caption className={styles.caption}>{t("connectors.calls.queriesCaption")}</caption>
            <thead>
              <tr>
                <th scope="col">{t("connectors.calls.queryKind")}</th>
                <th scope="col">{t("connectors.calls.request")}</th>
              </tr>
            </thead>
            <tbody>
              {view.queries.map((query) => (
                <tr key={query.kind}>
                  <th scope="row" className={styles.mono}>
                    {query.kind}
                  </th>
                  <td className={styles.mono}>{query.request}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
    </>
  );
}

/** The definition's committed files, read only, as text. */
export function Documents({
  documents,
  headingLevel = 3,
}: {
  documents: readonly ConnectorDocument[];
  headingLevel?: 3 | 4;
}) {
  const t = useT();
  const Heading = headingLevel === 3 ? "h3" : "h4";
  if (documents.length === 0) {
    return <p className={styles.muted}>{t("connectors.documents.none")}</p>;
  }
  return (
    <>
      {documents.map((document) => (
        <section key={document.path} aria-label={document.path}>
          <Heading className={styles.h4}>
            <code className={styles.mono}>{document.path}</code>
          </Heading>
          <pre className={styles.pre}>{document.text}</pre>
        </section>
      ))}
    </>
  );
}

/**
 * "How KNOTS calls it" (ADR 0018 section 7): every named request as a table (method,
 * path template below the base path, effect, paging), the mapping per field, the actions
 * and queries, and the definition's files read only. No secret and no reference value: the
 * slot is shown as "<slot> (mapped)". No base URL: paths start with "…".
 */
export function HowItCalls({
  view,
  connectorId,
  documents,
}: {
  view: CompiledView;
  connectorId: string;
  documents: readonly ConnectorDocument[];
}) {
  const t = useT();
  const headingId = useId();
  return (
    <section className={styles.panel} aria-labelledby={headingId}>
      <h2 id={headingId} className={styles.h2}>
        {t("connectors.calls.title")}
      </h2>
      <p className={styles.muted}>{t("connectors.calls.intro")}</p>
      <dl className={styles.facts}>
        <dt>{t("connectors.calls.auth")}</dt>
        <dd>
          {view.auth === undefined
            ? t("connectors.none")
            : t("connectors.calls.authValue", {
                scheme: t(`connectors.auth.${view.auth.scheme}`),
                slot: view.auth.slot,
              })}
        </dd>
        <dt>{t("connectors.calls.headers")}</dt>
        <dd>
          {view.headers.length === 0 ? (
            t("connectors.none")
          ) : (
            <ul className={styles.list}>
              {view.headers.map((header) => (
                <li key={header.name} className={styles.mono}>
                  {header.name}: {header.template}
                </li>
              ))}
            </ul>
          )}
        </dd>
        <dt>{t("connectors.calls.limits")}</dt>
        <dd>
          {t("connectors.calls.limitsValue", {
            pageSize: view.limits.pageSize ?? "",
            maxPages: view.limits.maxPages ?? "",
          })}
        </dd>
      </dl>
      <RequestsTable view={view} />
      <MappingTables view={view} />
      <ActionsTable view={view} connectorId={connectorId} />
      <h3 className={styles.h3}>{t("connectors.documents.title")}</h3>
      <p className={styles.muted}>{t("connectors.documents.intro")}</p>
      <Documents documents={documents} headingLevel={4} />
    </section>
  );
}
