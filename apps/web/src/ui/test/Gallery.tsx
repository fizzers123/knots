import { useState } from "react";

import type { BrowsePosition } from "../../shell/browse";
import { mono } from "../../styles/classes";
import {
  Browse,
  Button,
  buttonClassName,
  Chip,
  Classification,
  DataTable,
  Layer,
  PageHeader,
  Severity,
  SlaClock,
  Tabs,
  useHiddenWindows,
  Warning,
  Window,
} from "..";
import styles from "./Gallery.module.css";

/** A fixed "now", so the clocks read the same in every render. */
export const GALLERY_NOW = Date.parse("2026-11-04T09:18:00Z");
const at = (minutes: number) => new Date(GALLERY_NOW + minutes * 60_000).toISOString();

export const GALLERY_BROWSE: BrowsePosition = {
  caption: "SOC L2",
  href: "/queues/soc-l2",
  position: 3,
  total: 7,
  previous: "SEC-INC-48240",
  next: "SEC-INC-48226",
};

export const SIDE_WINDOWS = ["gallery.reporting-clocks", "gallery.recently-opened"] as const;

const ROWS = [
  {
    id: "SEC-INC-48243",
    title: "DDoS against the e-banking login",
    state: "Eradication",
    severity: "critical",
    assignee: "R. Keller",
    due: -70,
    cls: "confidential",
  },
  {
    id: "SEC-INC-48240",
    title: "Beacon to cdn-telemetry.example from PAY-ZH-T-APP01",
    state: "In progress",
    severity: "high",
    assignee: "Unassigned",
    due: 42,
    cls: "confidential",
  },
  {
    id: "SEC-INC-48213",
    title: "Malware contained on LAPTOP-ZH-0412",
    state: "Contained",
    severity: "high",
    assignee: "R. Keller",
    due: null,
    cls: "confidential",
  },
  {
    id: "SEC-INC-48226",
    title: "Supplier VPN account used from a new country",
    state: "In progress",
    severity: "medium",
    assignee: "Unassigned",
    due: 305,
    cls: "cid",
  },
  {
    id: "SEC-PRB-48241",
    title: "Proxy lets uncategorised domains through",
    state: "Open",
    severity: "low",
    assignee: "P. Frei",
    due: 9 * 24 * 60,
    cls: "internal",
  },
] as const;

function Queue() {
  const [view, setView] = useState("soc-l2");
  return (
    <>
      <div className={styles.views}>
        {[
          ["mine", "Assigned to me 4"],
          ["soc-l2", "SOC L2 7"],
          ["malware", "Malware Analysis 1"],
        ].map(([id = "", label]) => (
          <Button key={id} size="small" pressed={view === id} onClick={() => setView(id)}>
            {label}
          </Button>
        ))}
      </div>
      <DataTable label="SOC L2 work items" stack>
        <thead>
          <tr>
            <th scope="col">ID</th>
            <th scope="col">Title</th>
            <th scope="col">State</th>
            <th scope="col">Severity</th>
            <th scope="col">Assignee</th>
            <th scope="col">SLA</th>
            <th scope="col">Class</th>
          </tr>
        </thead>
        <tbody>
          {ROWS.map((row) => (
            <tr key={row.id} data-selected={row.id === "SEC-INC-48240" || undefined}>
              <td data-label="ID">
                <a href={`#${row.id}`} className={mono}>
                  {row.id}
                </a>
              </td>
              <td data-label="Title">{row.title}</td>
              <td data-label="State">
                <Chip>{row.state}</Chip>
              </td>
              <td data-label="Severity">
                <Severity level={row.severity} />
              </td>
              <td data-label="Assignee">{row.assignee}</td>
              <td data-label="SLA">
                {row.due === null ? (
                  <SlaClock dueAt={at(-30)} metAt={at(-60)} now={GALLERY_NOW} />
                ) : (
                  <SlaClock dueAt={at(row.due)} now={GALLERY_NOW} />
                )}
              </td>
              <td data-label="Class">
                <Classification value={row.cls} />
              </td>
            </tr>
          ))}
        </tbody>
      </DataTable>
    </>
  );
}

function Context() {
  return (
    <Tabs
      label="Context"
      inWindow
      idPrefix="gallery-context"
      tabs={[
        {
          id: "overview",
          label: "Overview",
          panel: (
            <p>
              Credential stealer reached C2 <span className={mono}>203.0.113.47</span> through the
              proxy.
            </p>
          ),
        },
        { id: "endpoint", label: "Endpoint", count: 1, panel: <p>LAPTOP-ZH-0412 isolated.</p> },
        { id: "network", label: "Network", count: 2, panel: <p>Rule #88 allowed SMB.</p> },
        { id: "email", label: "Email", count: 1, panel: <p>2 mails in the campaign.</p> },
        { id: "sandbox", label: "Sandbox", count: 1, panel: <p>VaultLeech Stealer.</p> },
        {
          id: "identity",
          label: "Identity and risk",
          count: 1,
          panel: <p>Jana Meier, risk high.</p>,
        },
        {
          id: "vulnerabilities",
          label: "Vulnerabilities",
          count: 1,
          panel: <p>7-Zip 24.07, CVE-2025-0411.</p>,
        },
      ]}
    />
  );
}

/**
 * Every component of the kit on one page, with the demo world's fictional data. The a11y
 * test renders it in both themes, and gallery/ serves it in Vite dev for the screenshots
 * against docs/design/workstation/mockups.html. Test-only: not a route of the app.
 */
export function Gallery() {
  const hidden = useHiddenWindows(SIDE_WINDOWS);
  return (
    <div className={styles.page}>
      <PageHeader
        breadcrumbs={[
          { label: "Detection and response" },
          { label: "SOC L2", href: "/queues/soc-l2" },
          { label: "SEC-INC-48213", mono: true },
        ]}
        browse={
          <Browse
            position={GALLERY_BROWSE}
            hrefFor={(id) => `/tickets/${id}`}
            keyShortcuts={{ previous: "[", next: "]" }}
          />
        }
        chips={
          <>
            <span className={mono}>SEC-INC-48213</span>
            <Chip>Incident</Chip>
            <Classification value="confidential" />
            <Chip tone="danger">FINMA full report overdue</Chip>
          </>
        }
        title="Malware contained on LAPTOP-ZH-0412"
        actions={
          <>
            <Button variant="primary">Move to Eradication</Button>
            <Button>Resolve…</Button>
            <Button disabled>Promote to PROD…</Button>
          </>
        }
        description="The UI kit of RD-004: windows, the page header, badges, tabs, the table and buttons."
      />

      <div className={styles.grid}>
        <div className={styles.column}>
          <Window id="gallery.summary" title="Summary" icon="summary" initiallyActive>
            <div className={styles.badges}>
              <Severity level="critical" />
              <Severity level="high" />
              <Severity level="medium" />
              <Severity level="low" />
              <Classification value="internal" />
              <Classification value="confidential" />
              <Classification value="cid" />
              <Layer layer="bronze" />
              <Layer layer="silver" />
              <Layer layer="gold" />
              <Chip tone="success">Isolated</Chip>
              <Chip tone="accent">Passing</Chip>
              <Chip tone="info">Info</Chip>
              <Chip tone="warning">Waiting</Chip>
              <Chip shape="box" mono>
                alerts
              </Chip>
              <Chip shape="box" mono dashed>
                3 newer in TEST
              </Chip>
            </div>
            <div className={styles.badges}>
              <Warning>Degraded</Warning>
              <SlaClock dueAt={at(-70)} now={GALLERY_NOW} />
              <SlaClock dueAt={at(42)} now={GALLERY_NOW} />
              <SlaClock dueAt={at(305)} now={GALLERY_NOW} />
              <SlaClock dueAt={at(-30)} metAt={at(-60)} now={GALLERY_NOW} />
              <Layer layer="gold" bare />
            </div>
          </Window>
          <Window id="gallery.context" title="Context" icon="context" note="1 to 8 switch tabs">
            <Context />
          </Window>
          <Window
            id="gallery.queue"
            title="My queue"
            icon="queue"
            note="sorted by SLA deadline"
            actions={
              <Button size="small" className={styles.barButton}>
                Sync
              </Button>
            }
            actionsPlacement="titlebar"
          >
            <Queue />
          </Window>
        </div>
        <div className={styles.column}>
          <Window id="gallery.next-steps" title="Next steps" icon="steps" controls={["collapse"]}>
            <p>Block indicator 203.0.113.47.</p>
            <a href="#all-actions" className={buttonClassName()}>
              All actions…
            </a>
          </Window>
          {SIDE_WINDOWS.map((id) => (
            <Window
              key={id}
              id={id}
              icon={id.endsWith("clocks") ? "clock" : "history"}
              title={id.endsWith("clocks") ? "Reporting clocks" : "Recently opened"}
              hideable
            >
              <p>FINMA full report overdue.</p>
            </Window>
          ))}
          {hidden.hidden.length > 0 ? (
            <Button onClick={hidden.showAll}>Show hidden windows</Button>
          ) : null}
        </div>
      </div>
    </div>
  );
}
