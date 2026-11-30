import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useId, useState } from "react";

import { useT } from "../i18n";
import { firewallObjectsQueryOptions, MY_REQUESTS_KEY, postFirewallRequest } from "../portal/api";
import {
  EMPTY_FIREWALL,
  ENVIRONMENTS,
  firewallBody,
  PORT_OF,
  PORT_SERVICES,
  type EnvironmentName,
  type PortServiceName,
} from "../portal/firewall";
import { ApiError } from "../shell/api";
import { Button, InAppLink } from "../ui";
import { Provenance } from "./ChangePreview";
import styles from "./Firewall.module.css";
import { firewallRulesQueryOptions, pathQueryOptions, type PathResult } from "./queries";

const ZONE_PREFIX = "zone:";

export interface RequestValues {
  environment: EnvironmentName | "";
  sourceZoneId: string;
  destinationZoneId: string;
  service: PortServiceName | "";
  justification: string;
}

export type RequestField = keyof RequestValues;

/** The errors per field (catalog keys) of a new-rule request. */
export function checkRequest(values: RequestValues): Partial<Record<RequestField, string>> {
  const errors: Partial<Record<RequestField, string>> = {};
  if (values.environment === "") errors.environment = "firewall.request.error.environment";
  if (!values.sourceZoneId.startsWith(ZONE_PREFIX)) {
    errors.sourceZoneId = "firewall.request.error.zone";
  }
  if (!values.destinationZoneId.startsWith(ZONE_PREFIX)) {
    errors.destinationZoneId = "firewall.request.error.zone";
  } else if (values.destinationZoneId === values.sourceZoneId) {
    errors.destinationZoneId = "firewall.request.error.sameZone";
  }
  if (values.service === "") errors.service = "firewall.request.error.service";
  if (values.justification.trim() === "") {
    errors.justification = "firewall.request.error.justification";
  }
  return errors;
}

/** The portal body: zones as source and destination, a permanent rule. */
export function requestBody(values: RequestValues) {
  return firewallBody({
    ...EMPTY_FIREWALL,
    environment: values.environment,
    service: values.service,
    source: {
      kind: "zone",
      ref: values.sourceZoneId.slice(ZONE_PREFIX.length),
      name: "",
      serviceId: "",
    },
    destination: {
      kind: "zone",
      ref: values.destinationZoneId.slice(ZONE_PREFIX.length),
      name: "",
      serviceId: "",
    },
    duration: "permanent",
    justification: values.justification.trim(),
  });
}

function PathPreview({ path, port }: { path: PathResult; port: number }) {
  const t = useT();
  const rules = useQuery(firewallRulesQueryOptions);
  const byId = new Map((rules.data ?? []).map((r) => [r.id, r]));
  const decided =
    path.ruleId === null || path.ruleId === undefined ? undefined : byId.get(path.ruleId);
  let verdict: string;
  if (path.ruleId === null || path.ruleId === undefined) verdict = t("firewall.request.noRule");
  else if (path.reachable) {
    verdict = t("firewall.request.alreadyAllowed", { rule: decided?.rule.policyId ?? path.ruleId });
  } else {
    verdict = t("firewall.request.denied", { rule: decided?.rule.policyId ?? path.ruleId });
  }
  return (
    <section className={styles.panel} data-testid="firewall-request-preview">
      <p className={styles.pending}>{t("firewall.request.previewTitle", { port })}</p>
      <p data-reachable={path.reachable}>{verdict}</p>
      {path.matchingRuleIds.length === 0 ? null : (
        <ul className={styles.touched} aria-label={t("firewall.request.matching")}>
          {path.matchingRuleIds.map((id) => {
            const rule = byId.get(id);
            return (
              <li key={id} data-rule={id}>
                <p className={styles.ruleName}>
                  {rule === undefined
                    ? id
                    : t("firewall.preview.rule", {
                        number: rule.rule.policyId,
                        name: rule.displayName,
                      })}
                  {rule !== undefined && rule.rule.action === "deny"
                    ? ` ${t("firewall.request.conflict")}`
                    : ""}
                </p>
                {rule === undefined ? null : <Provenance rule={rule} />}
              </li>
            );
          })}
        </ul>
      )}
      <p className={styles.muted}>{t("firewall.request.assessedLater")}</p>
    </section>
  );
}

/**
 * "Request a new rule" from a ticket (FT-010): a firewall request (FW-REQ) between two
 * zones, through the staff portal's existing route (`createFirewallRequest`). Before
 * submit, the preview analyses the path (`analyseFirewallPath`): which rule decides it
 * today, every rule that matches it (a deny is a conflict, an accept means a rule already
 * allows it) and each one's provenance. The justification names the source ticket, which
 * the activity feed links.
 */
export function RequestRuleForm({
  ticketId,
  onCancel,
}: {
  ticketId: string;
  onCancel?: () => void;
}) {
  const t = useT();
  const queryClient = useQueryClient();
  const formId = useId();
  const [values, setValues] = useState<RequestValues>({
    environment: "PROD",
    sourceZoneId: "",
    destinationZoneId: "",
    service: "",
    justification: t("firewall.request.justificationStart", { id: ticketId }),
  });
  const [errors, setErrors] = useState<Partial<Record<RequestField, string>>>({});
  const [path, setPath] = useState<{ key: string; result: PathResult; port: number } | null>(null);
  const [pathFailed, setPathFailed] = useState(false);
  const zones = useQuery({
    ...firewallObjectsQueryOptions(values.environment === "" ? "PROD" : values.environment, "zone"),
  });
  const submit = useMutation({
    mutationFn: postFirewallRequest,
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: MY_REQUESTS_KEY }),
  });
  const key = JSON.stringify(values);
  const fresh = path !== null && path.key === key;

  const update = (patch: Partial<RequestValues>) => {
    setValues((v) => ({ ...v, ...patch }));
    setErrors({});
  };

  const onPreview = async () => {
    const found = checkRequest(values);
    setErrors(found);
    if (Object.keys(found).length > 0 || values.service === "") return;
    const port = PORT_OF[values.service].port;
    setPathFailed(false);
    try {
      const result = await queryClient.fetchQuery(
        pathQueryOptions(values.sourceZoneId, values.destinationZoneId, port),
      );
      setPath({ key, result, port });
    } catch {
      setPathFailed(true);
    }
  };

  const onSubmit = () => {
    const body = requestBody(values);
    if (!fresh || body === undefined) return;
    submit.mutate(body);
  };

  if (submit.data !== undefined) {
    const id = submit.data.ticketId;
    return (
      <div className={styles.panel} role="status" data-testid="firewall-request-created">
        <p className={styles.pending}>{t("firewall.request.created", { id })}</p>
        <p className={styles.muted}>{t("firewall.request.next")}</p>
        <p>
          <InAppLink href={`/tickets/${encodeURIComponent(id)}`}>
            {t("firewall.propose.open", { id })}
          </InAppLink>
        </p>
      </div>
    );
  }

  const ids = (name: RequestField) => ({
    id: `${formId}-${name}`,
    "aria-invalid": errors[name] === undefined ? undefined : true,
    "aria-describedby": errors[name] === undefined ? undefined : `${formId}-${name}-error`,
  });
  const error = (name: RequestField) =>
    errors[name] === undefined ? null : (
      <p id={`${formId}-${name}-error`} className={styles.error}>
        {t(errors[name])}
      </p>
    );
  const zoneOptions = (zones.data?.items ?? []).filter((z) => z.kind === "zone");

  return (
    <section className={styles.form} aria-labelledby={`${formId}-title`}>
      <p id={`${formId}-title`} className={styles.panelTitle}>
        {t("firewall.request.title")}
      </p>
      <label htmlFor={`${formId}-environment`}>{t("firewall.request.environment")}</label>
      <select
        {...ids("environment")}
        value={values.environment}
        onChange={(e) =>
          update({
            environment: ENVIRONMENTS.find((env) => env === e.target.value) ?? "",
          })
        }
      >
        {ENVIRONMENTS.map((env) => (
          <option key={env} value={env}>
            {env}
          </option>
        ))}
      </select>
      {error("environment")}
      {(["sourceZoneId", "destinationZoneId"] as const).map((name) => (
        <div key={name} className={styles.field}>
          <label htmlFor={`${formId}-${name}`}>{t(`firewall.request.${name}`)}</label>
          <select
            {...ids(name)}
            value={values[name]}
            onChange={(e) =>
              update(
                name === "sourceZoneId"
                  ? { sourceZoneId: e.target.value }
                  : { destinationZoneId: e.target.value },
              )
            }
          >
            <option value="">{t("firewall.request.chooseZone")}</option>
            {zoneOptions.map((zone) => (
              <option key={zone.id} value={zone.id}>
                {zone.name}
              </option>
            ))}
          </select>
          {error(name)}
        </div>
      ))}
      <label htmlFor={`${formId}-service`}>{t("firewall.request.service")}</label>
      <select
        {...ids("service")}
        value={values.service}
        onChange={(e) => update({ service: PORT_SERVICES.find((s) => s === e.target.value) ?? "" })}
      >
        <option value="">{t("firewall.request.chooseService")}</option>
        {PORT_SERVICES.map((service) => (
          <option key={service} value={service}>
            {t(`portal.portService.${service}`)}
          </option>
        ))}
      </select>
      {error("service")}
      <label htmlFor={`${formId}-justification`}>{t("firewall.request.justification")}</label>
      <textarea
        {...ids("justification")}
        rows={3}
        value={values.justification}
        onChange={(e) => update({ justification: e.target.value })}
      />
      {error("justification")}
      <div className={styles.actions}>
        <Button onClick={() => void onPreview()}>{t("firewall.propose.preview")}</Button>
        <Button variant="primary" onClick={onSubmit} disabled={!fresh || submit.isPending}>
          {t("firewall.request.submit")}
        </Button>
        {onCancel === undefined ? null : (
          <Button onClick={onCancel}>{t("firewall.propose.cancel")}</Button>
        )}
      </div>
      {fresh ? null : <p className={styles.muted}>{t("firewall.propose.previewFirst")}</p>}
      {pathFailed ? (
        <p className={styles.error} role="alert">
          {t("firewall.request.previewFailed")}
        </p>
      ) : null}
      {submit.isError ? (
        <p className={styles.error} role="alert">
          {t(
            submit.error instanceof ApiError && [403, 404].includes(submit.error.status)
              ? "firewall.propose.error.forbidden"
              : "firewall.propose.error.failed",
          )}
        </p>
      ) : null}
      {fresh && path !== null ? <PathPreview path={path.result} port={path.port} /> : null}
    </section>
  );
}
