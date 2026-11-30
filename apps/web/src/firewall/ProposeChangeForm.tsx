import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useId, useState } from "react";

import type { HeadingLevel } from "../entities";
import { useT } from "../i18n";
import { ApiError } from "../shell/api";
import { Button, InAppLink } from "../ui";
import { ChangePreview } from "./ChangePreview";
import styles from "./Firewall.module.css";
import {
  CHANGE_KINDS,
  checkProposal,
  errorKey,
  initialValues,
  type ChangeKind,
  type FieldError,
  type ProposalErrors,
  type ProposalField,
  type ProposalValues,
} from "./proposal";
import { previewChange, proposeChange, type FirewallRule } from "./queries";

const TAGS = ["h1", "h2", "h3", "h4", "h5", "h6"] as const;

export interface ProposeChangeFormProps {
  rule: FirewallRule;
  /** The ticket the proposal comes from (usually the incident); editable in the form. */
  sourceTicketId: string;
  headingLevel: HeadingLevel;
  onCancel?: () => void;
}

function failure(error: unknown): string {
  if (error instanceof ApiError) return errorKey(error.status, error.reason);
  return "firewall.propose.error.failed";
}

/**
 * "Propose a change" to one firewall rule (FT-010): narrow it, modify it or remove it
 * (disable). Preview first: the API answers what the change would do (paths, risk,
 * conflicts, provenance) and creates nothing. Submit only the previewed proposal: it
 * creates the FW-CHG work item, which then follows the request workflow (four-eyes
 * approval, push with dry run, verify) on its own page.
 */
export function ProposeChangeForm({
  rule,
  sourceTicketId,
  headingLevel,
  onCancel,
}: ProposeChangeFormProps) {
  const t = useT();
  const queryClient = useQueryClient();
  const formId = useId();
  const Title = TAGS[headingLevel - 1] ?? "h6";
  const lists = {
    sourceAddresses: rule.rule.sourceAddresses,
    destinationAddresses: rule.rule.destinationAddresses,
    services: rule.rule.services,
  };
  const [values, setValues] = useState<ProposalValues>(() => initialValues(lists, sourceTicketId));
  const [errors, setErrors] = useState<ProposalErrors>({});
  /** The JSON of the body the shown preview is for: a later edit needs a new preview. */
  const [previewed, setPreviewed] = useState<string | null>(null);

  const preview = useMutation({ mutationFn: previewChange });
  const propose = useMutation({
    mutationFn: proposeChange,
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["firewall", "rules"] });
    },
  });

  const checked = checkProposal(rule.id, lists, values);
  const current = checked.body === undefined ? null : JSON.stringify(checked.body);
  const fresh = previewed !== null && previewed === current && preview.data !== undefined;

  const update = (patch: Partial<ProposalValues>) => {
    setValues((v) => ({ ...v, ...patch }));
    setErrors({});
    preview.reset();
  };

  const onPreview = () => {
    setErrors(checked.errors);
    if (checked.body === undefined) return;
    setPreviewed(JSON.stringify(checked.body));
    preview.mutate(checked.body);
  };

  const onSubmit = () => {
    if (!fresh || checked.body === undefined) return;
    propose.mutate(checked.body);
  };

  if (propose.data !== undefined) {
    const id = propose.data.ticketId;
    return (
      <div className={styles.panel} role="status" data-testid="firewall-change-created">
        <p className={styles.pending}>{t("firewall.propose.created", { id })}</p>
        <p className={styles.muted}>{t("firewall.propose.next")}</p>
        <p>
          <InAppLink href={`/tickets/${encodeURIComponent(id)}`}>
            {t("firewall.propose.open", { id })}
          </InAppLink>
        </p>
      </div>
    );
  }

  const field = (name: ProposalField) => {
    const error: FieldError | undefined = errors[name];
    const inputId = `${formId}-${name}`;
    const errorId = `${inputId}-error`;
    return {
      inputId,
      errorId,
      props: {
        id: inputId,
        "aria-invalid": error === undefined ? undefined : true,
        "aria-describedby": error === undefined ? undefined : errorId,
      },
      error:
        error === undefined ? null : (
          <p id={errorId} className={styles.error}>
            {t(error.key, error.params)}
          </p>
        ),
    };
  };
  const ticket = field("sourceTicketId");
  const sources = field("sourceAddresses");
  const destinations = field("destinationAddresses");
  const services = field("services");
  const reason = field("reasonMd");
  const lists_ = values.kind !== "disable";

  return (
    <section className={styles.form} aria-labelledby={`${formId}-title`}>
      <Title id={`${formId}-title`} className={styles.panelTitle}>
        {t("firewall.propose.title", { number: rule.rule.policyId, name: rule.displayName })}
      </Title>
      <fieldset className={styles.kinds}>
        <legend>{t("firewall.propose.kind")}</legend>
        {CHANGE_KINDS.map((kind: ChangeKind) => (
          <label key={kind}>
            <input
              type="radio"
              name={`${formId}-kind`}
              value={kind}
              checked={values.kind === kind}
              onChange={() => update({ kind })}
            />{" "}
            {t(`firewall.propose.kind.${kind}`)}
          </label>
        ))}
      </fieldset>
      <p className={styles.muted}>{t(`firewall.propose.kindHint.${values.kind}`)}</p>

      <label htmlFor={ticket.inputId}>{t("firewall.propose.sourceTicket")}</label>
      <input
        {...ticket.props}
        value={values.sourceTicketId}
        onChange={(e) => update({ sourceTicketId: e.target.value })}
        autoComplete="off"
      />
      {ticket.error}

      {lists_ ? (
        <>
          <label htmlFor={sources.inputId}>{t("firewall.propose.sources")}</label>
          <textarea
            {...sources.props}
            rows={3}
            value={values.sourceAddresses}
            onChange={(e) => update({ sourceAddresses: e.target.value })}
          />
          {sources.error}
          <label htmlFor={destinations.inputId}>{t("firewall.propose.destinations")}</label>
          <textarea
            {...destinations.props}
            rows={2}
            value={values.destinationAddresses}
            onChange={(e) => update({ destinationAddresses: e.target.value })}
          />
          {destinations.error}
          <label htmlFor={services.inputId}>{t("firewall.propose.services")}</label>
          <input
            {...services.props}
            value={values.services}
            onChange={(e) => update({ services: e.target.value })}
            autoComplete="off"
          />
          {services.error}
          <p className={styles.muted}>{t("firewall.propose.addressHint")}</p>
        </>
      ) : null}

      <label htmlFor={reason.inputId}>{t("firewall.propose.reason")}</label>
      <textarea
        {...reason.props}
        rows={3}
        value={values.reasonMd}
        onChange={(e) => update({ reasonMd: e.target.value })}
      />
      {reason.error}

      <div className={styles.actions}>
        <Button onClick={onPreview} disabled={preview.isPending}>
          {t("firewall.propose.preview")}
        </Button>
        <Button variant="primary" onClick={onSubmit} disabled={!fresh || propose.isPending}>
          {t("firewall.propose.submit")}
        </Button>
        {onCancel === undefined ? null : (
          <Button onClick={onCancel}>{t("firewall.propose.cancel")}</Button>
        )}
      </div>
      {fresh ? null : <p className={styles.muted}>{t("firewall.propose.previewFirst")}</p>}
      {preview.isPending ? (
        <p className={styles.muted} role="status">
          {t("firewall.propose.previewing")}
        </p>
      ) : null}
      {preview.isError ? (
        <p className={styles.error} role="alert">
          {t(failure(preview.error))}
        </p>
      ) : null}
      {propose.isError ? (
        <p className={styles.error} role="alert">
          {t(failure(propose.error))}
        </p>
      ) : null}
      {fresh && preview.data !== undefined ? (
        <ChangePreview
          preview={preview.data}
          headingLevel={Math.min(headingLevel + 1, 6) as HeadingLevel}
        />
      ) : null}
    </section>
  );
}
