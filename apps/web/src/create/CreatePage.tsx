import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";

import { knownRoles } from "../home/policy";
import { meQueryOptions } from "../home/queries";
import { useT } from "../i18n";
import { routePaths } from "../shell/paths";
import { buttonClassName, PageHeader, Window } from "../ui";
import { creatableTypes, isTicketType, TYPE_GROUP } from "./creatable";
import styles from "./Create.module.css";
import { useCreateCrumbs } from "./crumbs";
import { CreateTicketForm } from "./CreateTicketForm";

function useCreatable() {
  const me = useQuery(meQueryOptions);
  const user = me.data?.user;
  return {
    me,
    types: user === undefined ? [] : creatableTypes(knownRoles(user.roles)),
    groupIds: user?.groupIds ?? [],
  };
}

function Loading() {
  const t = useT();
  return (
    <p className={styles.hint} role="status">
      {t("common.loading")}
    </p>
  );
}

/**
 * /create lists the types the caller's roles may open by hand; /create/$ticketType shows
 * the form of one of them. A type outside the caller's list is refused here as well as
 * by the server (deny by default). RD-027: reached from New ▾ "All work item types…";
 * a page header ("New › Create a work item") and the types as raised links in a window.
 */
export function CreateChooserPage() {
  const t = useT();
  const crumbs = useCreateCrumbs();
  const { me, types } = useCreatable();
  return (
    <div className={styles.page}>
      <PageHeader
        breadcrumbs={crumbs.chooser}
        title={t("create.chooser.title")}
        description={types.length > 0 ? t("create.chooser.intro") : undefined}
      />
      {me.isPending ? (
        <Loading />
      ) : types.length === 0 ? (
        <p className={styles.notice}>{t("create.chooser.none")}</p>
      ) : (
        <Window
          id="create.types"
          title={t("create.chooser.window")}
          icon="list"
          note={t("create.chooser.note", { count: types.length })}
          initiallyActive
        >
          <ul className={styles.choices}>
            {types.map((type) => (
              <li key={type}>
                <Link
                  to={routePaths.createTicket}
                  params={{ ticketType: type }}
                  className={buttonClassName("default", "normal", styles.choice)}
                >
                  {t("create.chooser.option", {
                    type: t(`create.type.${type}`),
                    group: t(`create.group.${TYPE_GROUP[type]}`),
                  })}
                </Link>
              </li>
            ))}
          </ul>
        </Window>
      )}
    </div>
  );
}

/** The form is keyed by type: switching types starts from an empty form. */
export function CreateTicketPage({ ticketType }: { ticketType: string }) {
  const t = useT();
  const crumbs = useCreateCrumbs();
  const { me, types, groupIds } = useCreatable();
  if (me.isPending) {
    return (
      <div className={styles.page}>
        <PageHeader breadcrumbs={crumbs.chooser} title={t("create.chooser.title")} />
        <Loading />
      </div>
    );
  }
  if (!isTicketType(ticketType) || !types.includes(ticketType)) {
    return (
      <div className={styles.page}>
        <PageHeader breadcrumbs={crumbs.chooser} title={t("create.chooser.title")} />
        <p className={styles.notice} role="alert">
          {t("create.form.notAllowed")}
        </p>
        <p>
          <Link to={routePaths.create}>{t("create.form.backToChooser")}</Link>
        </p>
      </div>
    );
  }
  return (
    <div className={styles.page}>
      <CreateTicketForm key={ticketType} type={ticketType} myGroupIds={groupIds} />
    </div>
  );
}
