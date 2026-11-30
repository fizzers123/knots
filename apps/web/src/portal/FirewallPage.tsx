import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";

import { useT } from "../i18n";
import {
  firewallObjectsQueryOptions,
  inventoryServiceQueryOptions,
  inventoryServicesQueryOptions,
  MY_REQUESTS_KEY,
  postFirewallRequest,
  type MyRequest,
} from "./api";
import { submitErrors } from "./errors";
import {
  EMPTY_FIREWALL,
  EMPTY_OBJECT,
  ENVIRONMENTS,
  FIREWALL_FIELD_STEP,
  FIREWALL_SERVER_FIELDS,
  FIREWALL_STEPS,
  firewallBody,
  normaliseRef,
  OBJECT_KINDS,
  PORT_OF,
  PORT_SERVICES,
  TEMPORARY_MAX_DAYS,
  validateFirewallStep,
  type EnvironmentName,
  type FirewallField,
  type FirewallObject,
  type FirewallValues,
  type PortServiceName,
} from "./firewall";
import { hasErrors } from "./form";
import { useFormatDateTime } from "./format";
import styles from "./Portal.module.css";
import {
  Confirmation,
  controlProps,
  ErrorText,
  FreeTextField,
  ReviewList,
  useWizard,
  WizardFrame,
  type WizardState,
} from "./Wizard";

type Step = (typeof FIREWALL_STEPS)[number];
type Side = "source" | "destination";

const FIELD_ORDER: readonly FirewallField[] = [
  "environment",
  "service",
  "sourceKind",
  "sourceRef",
  "destinationKind",
  "destinationRef",
  "duration",
  "untilDate",
  "justification",
];

/**
 * "Request a firewall rule" (FW-REQ): environment and service from the port catalog,
 * source and destination from the inventory or zones, permanent or temporary, the
 * justification (the only free text), review, confirmation.
 */
export function FirewallPage() {
  const t = useT();
  const [created, setCreated] = useState<MyRequest | null>(null);
  const [round, setRound] = useState(0);
  if (created !== null) {
    return (
      <Confirmation
        prefix="portal.firewall"
        title={t("portal.firewall.confirmation")}
        ticketId={created.ticketId}
        againLabel={t("portal.firewall.again")}
        onAgain={() => {
          setCreated(null);
          setRound((n) => n + 1);
        }}
      />
    );
  }
  return <FirewallForm key={round} onCreated={setCreated} />;
}

function useServiceLabel(): (service: PortServiceName) => string {
  const t = useT();
  return (service) =>
    t("portal.firewall.serviceOption", {
      name: t(`portal.portService.${service}`),
      port: String(PORT_OF[service].port),
      protocol: PORT_OF[service].protocol,
    });
}

/**
 * Zones, and service instances for callers who cannot read the inventory, picked from
 * the portal's own catalog (`listFirewallObjects`): only zones and internal services. The
 * select's value is the canonical ref: `AT-1302` or a zone name.
 */
function CatalogPicker({
  wizard,
  side,
  object,
  environment,
  kind,
  onChange,
}: {
  wizard: WizardState<Step, FirewallField>;
  side: Side;
  object: FirewallObject;
  environment: EnvironmentName | "";
  kind: "zone" | "service_instance";
  onChange: (object: FirewallObject) => void;
}) {
  const t = useT();
  const refField: FirewallField = side === "source" ? "sourceRef" : "destinationRef";
  const catalog = useQuery({
    ...firewallObjectsQueryOptions(environment === "" ? "PROD" : environment, kind),
    enabled: environment !== "",
  });
  const items = catalog.data?.items ?? [];
  const canonicalRefOf = (id: string) => normaliseRef(kind, id.slice(id.indexOf(":") + 1));
  const label = kind === "zone" ? t("portal.firewall.ref.zone") : t("portal.firewall.instanceId");
  return (
    <div className={styles.field}>
      <label htmlFor={wizard.fieldId(refField)} className={styles.label}>
        {label}
      </label>
      <select
        {...controlProps(wizard, refField)}
        className={styles.input}
        aria-required="true"
        disabled={catalog.isPending}
        value={normaliseRef(kind, object.ref)}
        onChange={(event) => {
          const item = items.find((entry) => canonicalRefOf(entry.id) === event.target.value);
          onChange({ ...object, ref: event.target.value, name: item?.name ?? "" });
        }}
      >
        <option value="">
          {catalog.data !== undefined && items.length === 0
            ? t("portal.firewall.nothingToChoose")
            : t("portal.firewall.chooseInstance")}
        </option>
        {items.map((item) => (
          <option key={item.id} value={canonicalRefOf(item.id)}>
            {item.name}
          </option>
        ))}
      </select>
      {catalog.isError ? (
        <p className={styles.hint}>{t("portal.firewall.catalogUnavailable")}</p>
      ) : null}
      <ErrorText wizard={wizard} field={refField} />
    </div>
  );
}

/**
 * Service instances picked from the inventory, when the caller may read it. Employees cannot
 * read the inventory (403): they pick from the portal's catalog.
 */
function InstancePicker({
  wizard,
  side,
  object,
  environment,
  onChange,
}: {
  wizard: WizardState<Step, FirewallField>;
  side: Side;
  object: FirewallObject;
  environment: EnvironmentName | "";
  onChange: (object: FirewallObject) => void;
}) {
  const t = useT();
  const refField: FirewallField = side === "source" ? "sourceRef" : "destinationRef";
  const services = useQuery(inventoryServicesQueryOptions);
  const detail = useQuery({
    ...inventoryServiceQueryOptions(object.serviceId),
    enabled: object.serviceId !== "",
  });
  const serviceSelectId = `${wizard.baseId}-${side}-service`;

  const inventoryUnavailable =
    services.isError || (services.data !== undefined && services.data.items.length === 0);
  if (inventoryUnavailable) {
    return (
      <CatalogPicker
        wizard={wizard}
        side={side}
        object={object}
        environment={environment}
        kind="service_instance"
        onChange={onChange}
      />
    );
  }
  if (services.data === undefined) {
    return (
      <p role="status" className={styles.hint}>
        {t("common.loading")}
      </p>
    );
  }
  const instances = (detail.data?.instances ?? []).filter(
    (instance) => environment === "" || instance.environment === environment,
  );
  return (
    <div className={styles.row}>
      <div className={styles.field}>
        <label htmlFor={serviceSelectId} className={styles.label}>
          {t("portal.firewall.serviceOfInstance")}
        </label>
        <select
          id={serviceSelectId}
          className={styles.input}
          value={object.serviceId}
          onChange={(event) =>
            onChange({ ...object, serviceId: event.target.value, ref: "", name: "" })
          }
        >
          <option value="">{t("portal.firewall.chooseService")}</option>
          {services.data.items.map((service) => (
            <option key={service.id} value={service.id}>
              {t("portal.firewall.inventoryOption", { name: service.name, id: service.id })}
            </option>
          ))}
        </select>
      </div>
      <div className={styles.field}>
        <label htmlFor={wizard.fieldId(refField)} className={styles.label}>
          {t("portal.firewall.instance")}
        </label>
        <select
          {...controlProps(wizard, refField)}
          className={styles.input}
          aria-required="true"
          disabled={object.serviceId === "" || detail.isPending}
          value={normaliseRef("service_instance", object.ref)}
          onChange={(event) => {
            const instance = instances.find((item) => item.id === event.target.value);
            onChange({ ...object, ref: event.target.value, name: instance?.name ?? "" });
          }}
        >
          <option value="">
            {object.serviceId !== "" && detail.data !== undefined && instances.length === 0
              ? t("portal.firewall.noInstances")
              : t("portal.firewall.chooseInstance")}
          </option>
          {instances.map((instance) => (
            <option key={instance.id} value={instance.id}>
              {t("portal.firewall.inventoryOption", { name: instance.name, id: instance.id })}
            </option>
          ))}
        </select>
        <ErrorText wizard={wizard} field={refField} />
      </div>
    </div>
  );
}

function ObjectPicker({
  wizard,
  side,
  object,
  environment,
  onChange,
}: {
  wizard: WizardState<Step, FirewallField>;
  side: Side;
  object: FirewallObject;
  environment: EnvironmentName | "";
  onChange: (object: FirewallObject) => void;
}) {
  const t = useT();
  const kindField: FirewallField = side === "source" ? "sourceKind" : "destinationKind";
  const refField: FirewallField = side === "source" ? "sourceRef" : "destinationRef";
  const hintId = `${wizard.fieldId(refField)}-hint`;
  return (
    <fieldset
      className={styles.fieldset}
      aria-describedby={wizard.errors[kindField] ? wizard.errorId(kindField) : undefined}
    >
      <legend className={styles.label}>{t(`portal.firewall.field.${side}`)}</legend>
      <ul className={styles.inlineChoices}>
        {OBJECT_KINDS.map((kind, index) => {
          const id = index === 0 ? wizard.fieldId(kindField) : `${wizard.baseId}-${side}-${kind}`;
          return (
            <li key={kind} className={styles.choice}>
              <input
                id={id}
                type="radio"
                name={`${wizard.baseId}-${side}-kind`}
                checked={object.kind === kind}
                onChange={() => onChange({ ...EMPTY_OBJECT, kind })}
              />
              <label htmlFor={id}>{t(`portal.firewall.kind.${kind}`)}</label>
            </li>
          );
        })}
      </ul>
      <ErrorText wizard={wizard} field={kindField} />
      {object.kind === "service_instance" && (
        <InstancePicker
          wizard={wizard}
          side={side}
          object={object}
          environment={environment}
          onChange={onChange}
        />
      )}
      {object.kind === "zone" && (
        <CatalogPicker
          wizard={wizard}
          side={side}
          object={object}
          environment={environment}
          kind="zone"
          onChange={onChange}
        />
      )}
      {object.kind === "host" && (
        <div className={styles.field}>
          <label htmlFor={wizard.fieldId(refField)} className={styles.label}>
            {t(`portal.firewall.ref.${object.kind}`)}
          </label>
          <p id={hintId} className={styles.hint}>
            {t(`portal.firewall.refHint.${object.kind}`)}
          </p>
          <input
            {...controlProps(wizard, refField, hintId)}
            className={styles.input}
            type="text"
            autoComplete="off"
            spellCheck={false}
            maxLength={200}
            aria-required="true"
            value={object.ref}
            onChange={(event) => onChange({ ...object, ref: event.target.value })}
          />
          <ErrorText wizard={wizard} field={refField} />
        </div>
      )}
    </fieldset>
  );
}

function FirewallForm({ onCreated }: { onCreated: (item: MyRequest) => void }) {
  const t = useT();
  const formatDateTime = useFormatDateTime();
  const serviceLabel = useServiceLabel();
  const queryClient = useQueryClient();
  const wizard = useWizard<Step, FirewallField>(FIREWALL_STEPS);
  const [values, setValues] = useState<FirewallValues>(EMPTY_FIREWALL);
  const set = <K extends keyof FirewallValues>(key: K, value: FirewallValues[K]) =>
    setValues((current) => ({ ...current, [key]: value }));

  const create = useMutation({
    mutationFn: postFirewallRequest,
    onSuccess: async (item) => {
      await queryClient.invalidateQueries({ queryKey: MY_REQUESTS_KEY });
      onCreated(item);
    },
    onError: (error) => {
      const { fields, general } = submitErrors(error, FIREWALL_SERVER_FIELDS);
      const first = FIELD_ORDER.find((field) => fields[field] !== undefined);
      if (first !== undefined) wizard.go(FIREWALL_FIELD_STEP[first]);
      wizard.showErrors(fields, general);
    },
  });

  const onNext = () => {
    const errors = validateFirewallStep(wizard.step, values, new Date());
    if (hasErrors(errors)) {
      const first = FIELD_ORDER.find((field) => errors[field] !== undefined);
      if (wizard.step === "review" && first !== undefined) wizard.go(FIREWALL_FIELD_STEP[first]);
      wizard.showErrors(errors);
      return;
    }
    wizard.clearErrors();
    if (wizard.step !== "review") {
      const next = FIREWALL_STEPS[wizard.index + 1];
      if (next !== undefined) wizard.go(next);
      return;
    }
    const body = firewallBody(values);
    if (body === undefined) {
      wizard.showErrors({}, { key: "portal.error.invalid" });
      return;
    }
    create.mutate(body);
  };

  const fieldLabel = (field: FirewallField) => t(`portal.firewall.field.${field}`);
  const objectText = (object: FirewallObject) =>
    object.kind === ""
      ? ""
      : t("portal.firewall.review.object", {
          kind: t(`portal.firewall.kind.${object.kind}`),
          ref: object.name === "" ? normaliseRef(object.kind, object.ref) : object.name,
        });
  const environmentHint = `${wizard.baseId}-environment-hint`;
  const untilHint = `${wizard.baseId}-until-hint`;

  return (
    <WizardFrame
      wizard={wizard}
      steps={FIREWALL_STEPS}
      prefix="portal.firewall"
      icon="rule"
      fieldOrder={FIELD_ORDER}
      fieldLabel={fieldLabel}
      onNext={onNext}
      submitting={create.isPending}
    >
      {wizard.step === "service" && (
        <>
          <fieldset
            className={styles.fieldset}
            aria-describedby={[
              environmentHint,
              wizard.errors.environment ? wizard.errorId("environment") : "",
            ]
              .filter(Boolean)
              .join(" ")}
          >
            <legend className={styles.label}>{fieldLabel("environment")}</legend>
            <p id={environmentHint} className={styles.hint}>
              {t("portal.firewall.environmentHint")}
            </p>
            <ul className={styles.inlineChoices}>
              {ENVIRONMENTS.map((environment, index) => {
                const id =
                  index === 0
                    ? wizard.fieldId("environment")
                    : `${wizard.baseId}-env-${environment}`;
                return (
                  <li key={environment} className={styles.choice}>
                    <input
                      id={id}
                      type="radio"
                      name={`${wizard.baseId}-environment`}
                      checked={values.environment === environment}
                      onChange={() => set("environment", environment)}
                    />
                    <label htmlFor={id}>{t(`portal.environment.${environment}`)}</label>
                  </li>
                );
              })}
            </ul>
            <ErrorText wizard={wizard} field="environment" />
          </fieldset>
          <div className={styles.field}>
            <label htmlFor={wizard.fieldId("service")} className={styles.label}>
              {fieldLabel("service")}
            </label>
            <select
              {...controlProps(wizard, "service")}
              className={styles.input}
              aria-required="true"
              value={values.service}
              onChange={(event) => {
                const service = PORT_SERVICES.find((item) => item === event.target.value);
                set("service", service ?? "");
              }}
            >
              <option value="">{t("portal.firewall.chooseService")}</option>
              {PORT_SERVICES.map((service) => (
                <option key={service} value={service}>
                  {serviceLabel(service)}
                </option>
              ))}
            </select>
            <ErrorText wizard={wizard} field="service" />
          </div>
        </>
      )}

      {wizard.step === "objects" && (
        <>
          <ObjectPicker
            wizard={wizard}
            side="source"
            object={values.source}
            environment={values.environment}
            onChange={(object) => set("source", object)}
          />
          <ObjectPicker
            wizard={wizard}
            side="destination"
            object={values.destination}
            environment={values.environment}
            onChange={(object) => set("destination", object)}
          />
        </>
      )}

      {wizard.step === "duration" && (
        <fieldset
          className={styles.fieldset}
          aria-describedby={wizard.errors.duration ? wizard.errorId("duration") : undefined}
        >
          <legend className={styles.label}>{fieldLabel("duration")}</legend>
          <ul className={styles.choices}>
            {(["permanent", "temporary"] as const).map((duration, index) => {
              const id =
                index === 0 ? wizard.fieldId("duration") : `${wizard.baseId}-duration-${duration}`;
              return (
                <li key={duration} className={styles.choice}>
                  <input
                    id={id}
                    type="radio"
                    name={`${wizard.baseId}-duration`}
                    checked={values.duration === duration}
                    onChange={() => set("duration", duration)}
                  />
                  <label htmlFor={id}>
                    <span className={styles.choiceName}>
                      {t(`portal.firewall.duration.${duration}`)}
                    </span>
                    <span className={styles.choiceHint}>
                      {t(`portal.firewall.durationHint.${duration}`)}
                    </span>
                  </label>
                </li>
              );
            })}
          </ul>
          <ErrorText wizard={wizard} field="duration" />
          {values.duration === "temporary" && (
            <div className={styles.field}>
              <label htmlFor={wizard.fieldId("untilDate")} className={styles.label}>
                {fieldLabel("untilDate")}
              </label>
              <p id={untilHint} className={styles.hint}>
                {t("portal.firewall.untilHint", { days: TEMPORARY_MAX_DAYS })}
              </p>
              <input
                {...controlProps(wizard, "untilDate", untilHint)}
                className={styles.input}
                type="date"
                aria-required="true"
                value={values.untilDate}
                onChange={(event) => set("untilDate", event.target.value)}
              />
              <ErrorText wizard={wizard} field="untilDate" />
            </div>
          )}
        </fieldset>
      )}

      {wizard.step === "justification" && (
        <FreeTextField
          wizard={wizard}
          field="justification"
          label={fieldLabel("justification")}
          hint={t("portal.firewall.justificationHint")}
          value={values.justification}
          onChange={(value) => set("justification", value)}
        />
      )}

      {wizard.step === "review" && (
        <ReviewList
          wizard={wizard}
          stepName={(step) => t(`portal.firewall.step.${step}`)}
          items={[
            {
              id: "environment",
              label: fieldLabel("environment"),
              value: values.environment === "" ? "" : t(`portal.environment.${values.environment}`),
              step: "service",
            },
            {
              id: "service",
              label: fieldLabel("service"),
              value: values.service === "" ? "" : serviceLabel(values.service),
              step: "service",
            },
            {
              id: "source",
              label: t("portal.firewall.field.source"),
              value: objectText(values.source),
              step: "objects",
            },
            {
              id: "destination",
              label: t("portal.firewall.field.destination"),
              value: objectText(values.destination),
              step: "objects",
            },
            {
              id: "duration",
              label: fieldLabel("duration"),
              value:
                values.duration === "temporary"
                  ? t("portal.firewall.review.until", {
                      date: formatDateTime(`${values.untilDate}T12:00:00`, "date"),
                    })
                  : t("portal.firewall.duration.permanent"),
              step: "duration",
            },
            {
              id: "justification",
              label: fieldLabel("justification"),
              value: <span className={styles.freeText}>{values.justification}</span>,
              step: "justification",
            },
          ]}
        />
      )}
    </WizardFrame>
  );
}
