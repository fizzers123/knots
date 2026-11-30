import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";

import { useT } from "../i18n";
import { definitionsQueryOptions, versionQueryOptions } from "./api";
import { eventsRequest, readCompiled } from "./compiled";
import { pagingText, requestLine } from "./HowItCalls";
import { styles } from "./parts";
import { connectorIdOf, connectorRoutePaths } from "./paths";
import { opensConnectorFromTopology, readsConnectors } from "./permissions";

/**
 * The connector id the topology may link, or `undefined`.
 *
 * The ways into Admin → Connectors from other pages (CN-030):
 * - the flow page names its input: "Input: connector defender-xdr v1, GET …/alerts_v2,
 *   next-link paging", linked to the connector page (the link the user missed, ADR 0018
 *   section 7);
 * - the topology panel's "Open connector", next to "Open flow" and for the same roles
 *   (GP-013); the id is checked with the id pattern before it becomes a link;
 * - the Bronze band of Admin → Flows: each source row links its connector (BD-007), for
 *   `connector.read` roles and only for a source that is a connector definition.
 */
export function linkableConnectorId(roles: readonly string[], id: string): string | undefined {
  return opensConnectorFromTopology(roles) ? connectorIdOf(id) : undefined;
}

export function OpenConnector({
  roles,
  connectorId,
  className,
}: {
  roles: readonly string[];
  connectorId: string;
  className?: string;
}) {
  const t = useT();
  const linked = linkableConnectorId(roles, connectorId);
  if (linked === undefined) return null;
  return (
    <Link
      to={connectorRoutePaths.connector}
      params={{ connectorId: linked }}
      className={className}
      aria-label={t("connectors.open.label", { id: linked })}
    >
      {t("connectors.open.action")}
    </Link>
  );
}

function InputLine({ connectorId, version }: { connectorId: string; version: number }) {
  const t = useT();
  const detail = useQuery(versionQueryOptions(connectorId, version));
  const view = detail.data === undefined ? undefined : readCompiled(detail.data.compiled);
  const request = view === undefined ? undefined : eventsRequest(view);
  return (
    <p data-flow-input={connectorId}>
      {t("connectors.input.label")}{" "}
      <Link to={connectorRoutePaths.connector} params={{ connectorId }}>
        {t("connectors.input.connector", { id: connectorId, version })}
      </Link>
      {request !== undefined ? (
        <>
          {", "}
          <code className={styles.mono}>{requestLine(request)}</code>
          {`, ${pagingText(t, request.paging)}`}
        </>
      ) : null}
    </p>
  );
}

/**
 * The flow page's input line for a flow that reads `sourceId`. Nothing for a role without
 * `connector.read`, for a source that is not a connector definition, or without PROD.
 */
export function FlowInput({
  sourceId,
  roles,
}: {
  sourceId: string | null | undefined;
  roles: readonly string[];
}) {
  const allowed = readsConnectors(roles);
  const connectorId = connectorIdOf(sourceId);
  const definitions = useQuery({
    ...definitionsQueryOptions,
    enabled: allowed && connectorId !== undefined,
  });
  if (!allowed || connectorId === undefined) return null;
  const definition = definitions.data?.find((d) => d.connectorId === connectorId);
  if (definition?.prod == null) return null;
  return <InputLine connectorId={connectorId} version={definition.prod.version} />;
}

/**
 * The connector of a Bronze source in Admin → Flows (BD-007, the link CN-030 promised): the
 * source id is the connector id. Nothing for a role without `connector.read`; "No
 * connector" for a source that is not a connector definition (`portal`, KNOTS itself), and
 * nothing while the definitions load or when they fail (the band still shows the counts).
 */
export function SourceConnectorLink({
  sourceId,
  roles,
}: {
  sourceId: string;
  roles: readonly string[];
}) {
  const t = useT();
  const allowed = readsConnectors(roles);
  const connectorId = connectorIdOf(sourceId);
  const definitions = useQuery({ ...definitionsQueryOptions, enabled: allowed });
  if (!allowed || definitions.data === undefined) return null;
  const known =
    connectorId !== undefined && definitions.data.some((d) => d.connectorId === connectorId);
  if (!known) return <span className={styles.muted}>{t("connectors.source.none")}</span>;
  return (
    <Link
      to={connectorRoutePaths.connector}
      params={{ connectorId }}
      aria-label={t("connectors.open.label", { id: connectorId })}
    >
      {t("connectors.open.action")}
    </Link>
  );
}
