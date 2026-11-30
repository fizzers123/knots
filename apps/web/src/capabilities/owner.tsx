import { useLocale, useT, type Translate } from "../i18n";
import { DataTable, Warning, Window } from "../ui";
import type { CapabilityPage } from "./api";
import styles from "./Capabilities.module.css";
import { shortSha, utcTime } from "./format";
import { NotebookLink } from "./parts";
import type { CapabilityName } from "./paths";

/**
 * The owner team of a capability (FT-011, ADR 0024 O8): the owner in force as the
 * promotion gate resolves it and how it came to be, a declared owner that is not in force
 * yet, and each change of the owner in force. Team names are the directory's (the API's
 * `name`, an assignment group's); the configured owner group has none and shows its id.
 */
export type CapabilityOwner = CapabilityPage["owner"];
export type OwnerChange = CapabilityOwner["inForce"];
export type OwnerTeam = NonNullable<OwnerChange["team"]>;

/** Whether an owner-approved change can be approved now, and why not (the gate's codes). */
export type OwnerState = "in_force" | "owner_team_missing" | "owner_team_unknown";

export function ownerState(change: OwnerChange): OwnerState {
  if (change.team == null) return "owner_team_missing";
  return change.team.known ? "in_force" : "owner_team_unknown";
}

export function TeamName({ team }: { team: OwnerTeam }) {
  const t = useT();
  if (team.name != null)
    return (
      <>
        {team.name} <span className={`${styles.mono} ${styles.small}`}>({team.groupId})</span>
      </>
    );
  return (
    <>
      <span className={styles.mono}>{team.groupId}</span>
      {team.known ? (
        <span className={styles.small}> {t("capabilities.ownerTeam.configured")}</span>
      ) : null}
    </>
  );
}

function teamText(team: OwnerTeam | null | undefined, t: Translate): string {
  if (team == null) return t("capabilities.ownerTeam.missingTeam");
  return team.name ?? team.groupId;
}

/** How the change came about: the shipped release, a baseline or a promotion. */
function How({ change }: { change: OwnerChange }) {
  const t = useT();
  const locale = useLocale();
  const now = new Date();
  if (change.kind == null) return <>{t("capabilities.ownerTeam.how.shipped")}</>;
  const at = change.activatedAt == null ? "" : utcTime(change.activatedAt, locale, now);
  const notebook = change.notebookId == null ? null : <NotebookLink id={change.notebookId} />;
  if (change.kind === "baseline")
    return (
      <>
        {t("capabilities.ownerTeam.how.baseline", { version: change.version ?? 0, at })} {notebook}
      </>
    );
  const approvers = change.approverIds ?? [];
  return (
    <>
      {t(`capabilities.ownerTeam.how.${change.kind}`, {
        version: change.version ?? 0,
        at,
        promoter: change.activatedBy ?? "",
      })}{" "}
      {notebook}
      {change.commitSha == null ? null : (
        <span className={`${styles.mono} ${styles.small}`}> · {shortSha(change.commitSha)}</span>
      )}
      <span className={styles.small}>
        {" · "}
        {approvers.length === 0
          ? t("capabilities.ownerTeam.noApprover")
          : t("capabilities.ownerTeam.approvedBy", { approvers: approvers.join(", ") })}
      </span>
    </>
  );
}

function InForce({ change }: { change: OwnerChange }) {
  const t = useT();
  const state = ownerState(change);
  return (
    <div className={styles.decide}>
      <p>
        <strong>{t("capabilities.ownerTeam.inForce")}</strong>{" "}
        {change.team == null ? null : <TeamName team={change.team} />}
        {state === "in_force" ? null : (
          <>
            {" "}
            <Warning>{t(`capabilities.ownerTeam.state.${state}`)}</Warning>
          </>
        )}
      </p>
      <p className={styles.small}>
        <How change={change} />
      </p>
    </div>
  );
}

function Pending({ owner, capability }: { owner: CapabilityOwner; capability: CapabilityName }) {
  const t = useT();
  const pending = owner.pending;
  if (pending == null) return null;
  const state = ownerState(owner.inForce);
  return (
    <div
      className={styles.decide}
      role="status"
      aria-label={t("capabilities.ownerTeam.pendingLabel")}
    >
      <p>
        <strong>{t("capabilities.ownerTeam.pendingTitle")}</strong> <TeamName team={pending.team} />
        <span className={`${styles.mono} ${styles.small}`}> · {shortSha(pending.commitSha)}</span>
      </p>
      <p className={styles.small}>
        {t("capabilities.ownerTeam.pending", {
          team: teamText(pending.team, t),
          capability: t(`capability.${capability}`),
          approver: teamText(owner.inForce.team, t),
        })}
      </p>
      {state === "in_force" ? null : (
        <p className={styles.small}>
          <Warning>{t(`capabilities.ownerTeam.pendingBlocked.${state}`)}</Warning>
        </p>
      )}
      {pending.team.known ? null : (
        <p className={styles.small}>
          <Warning>{t("capabilities.ownerTeam.pendingUnknown")}</Warning>
        </p>
      )}
    </div>
  );
}

function History({ owner }: { owner: CapabilityOwner }) {
  const t = useT();
  const history = owner.history ?? [];
  return (
    <>
      <DataTable label={t("capabilities.ownerTeam.history")} stack>
        <thead>
          <tr>
            <th scope="col">{t("capabilities.ownerTeam.column.team")}</th>
            <th scope="col">{t("capabilities.ownerTeam.column.how")}</th>
          </tr>
        </thead>
        <tbody>
          {history.map((change, index) => (
            <tr key={`${change.activatedAt ?? "shipped"}-${String(index)}`}>
              <td data-label={t("capabilities.ownerTeam.column.team")}>
                {change.team == null ? (
                  <Warning>{t("capabilities.ownerTeam.missingTeam")}</Warning>
                ) : (
                  <TeamName team={change.team} />
                )}
              </td>
              <td data-label={t("capabilities.ownerTeam.column.how")}>
                <How change={change} />
              </td>
            </tr>
          ))}
        </tbody>
      </DataTable>
      {owner.historyTruncated === true ? (
        <p className={styles.footnote}>{t("capabilities.ownerTeam.truncated")}</p>
      ) : null}
    </>
  );
}

export function Owner({ page, capability }: { page: CapabilityPage; capability: CapabilityName }) {
  const t = useT();
  const owner = page.owner;
  return (
    <Window
      id="capability.owner"
      title={t("capabilities.ownerTeam.title")}
      icon="handover"
      note={t("capabilities.ownerTeam.note")}
    >
      <InForce change={owner.inForce} />
      <Pending owner={owner} capability={capability} />
      <History owner={owner} />
      <p className={styles.footnote}>{t("capabilities.ownerTeam.footnote")}</p>
    </Window>
  );
}
