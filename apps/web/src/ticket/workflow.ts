import type { Priority, Ticket, Workflow } from "./types";
import { PRIORITIES } from "./types";

/**
 * State and severity changes follow the workflow from `listWorkflows`; the UI never
 * hard-codes states or transitions (they are data, see packages/contracts/workflows.py).
 */
export function workflowFor(
  workflows: readonly Workflow[] | undefined,
  type: Ticket["type"],
): Workflow | undefined {
  return workflows?.find((workflow) => workflow.ticketTypes.includes(type));
}

/** States reachable in one step from `state`, in workflow order (as the API computes it). */
export function allowedNextStates(workflow: Workflow, state: string): string[] {
  const targets = new Set(
    workflow.transitions.filter((t) => t.fromState === state).map((t) => t.toState),
  );
  return workflow.states.filter((s) => targets.has(s));
}

/** A state without outgoing transitions ends the workflow (for example `closed`). */
export function isFinalState(workflow: Workflow, state: string): boolean {
  return allowedNextStates(workflow, state).length === 0;
}

/**
 * Severities the ticket may change to: every other priority, as long as the workflow
 * has not ended. A closed ticket keeps the severity it was closed with.
 */
export function allowedSeverities(workflow: Workflow, ticket: Ticket): Priority[] {
  if (isFinalState(workflow, ticket.state)) return [];
  return PRIORITIES.filter((priority) => priority !== ticket.priority);
}

/** Lower index is less severe. */
export function severityRank(priority: Priority): number {
  return PRIORITIES.indexOf(priority);
}

/**
 * A downgrade lowers the severity. It needs a confirmation and a reason: one stray click
 * must never turn a High incident into a Low one (its SLA and reporting follow it).
 */
export function isDowngrade(from: Priority | null | undefined, to: Priority): boolean {
  return from != null && severityRank(to) < severityRank(from);
}

/**
 * Targets that have their own form on the page and are never offered as a plain state
 * button: a security report is converted or closed through the triage panel, which also
 * records the requester's answer.
 */
const OWN_FORM_TARGETS: Readonly<Partial<Record<Ticket["type"], readonly string[]>>> = {
  security_report: ["converted", "closed"],
};

/** The state in which a work item waits for a four-eyes decision (vibesoar_policy). */
export function decisionState(type: Ticket["type"]): string {
  return type === "security_exception" ? "assessing" : "waiting_for_approval";
}

/**
 * Next states offered as buttons: the allowed transitions without the targets that have
 * their own form, and without the decision outcomes. From the decision state, `approved`
 * and `rejected` come from the approvers' four-eyes decision, never from a state button
 * (only a leaver, which needs no approval, may be moved to `approved`). The API refuses
 * them anyway (`transition_targets`); hiding them keeps the page honest.
 */
export function visibleTransitions(workflow: Workflow, ticket: Pick<Ticket, "type" | "state">) {
  const hidden = new Set(OWN_FORM_TARGETS[ticket.type] ?? []);
  if (ticket.state === decisionState(ticket.type)) {
    hidden.add("rejected");
    if (ticket.type !== "leaver") hidden.add("approved");
  }
  return allowedNextStates(workflow, ticket.state).filter((state) => !hidden.has(state));
}

/** Closed states of the workflow (the contract's `closedStates`, else the final states). */
export function closedStates(workflow: Workflow): string[] {
  const listed = workflow.closedStates ?? [];
  return listed.length > 0 ? listed : workflow.states.filter((s) => isFinalState(workflow, s));
}

export function isClosedState(workflow: Workflow, state: string): boolean {
  return closedStates(workflow).includes(state);
}

/**
 * Work item types that "Resolve…" may walk to their end state: cases and tasks. Requests
 * never: their steps (approved, implemented) record real work and four-eyes decisions.
 */
const RESOLVABLE_TYPES: ReadonlySet<Ticket["type"]> = new Set([
  "incident",
  "threat_hunt",
  "problem",
  "vulnerability",
]);

/**
 * The shortest chain of visible transitions from the current state to a closed state, for
 * "Resolve…" (each step is its own audited transition). Empty when the type is not
 * resolvable, the ticket is already closed or no closed state can be reached.
 */
export function resolvePath(workflow: Workflow, ticket: Pick<Ticket, "type" | "state">): string[] {
  if (!RESOLVABLE_TYPES.has(ticket.type) || isClosedState(workflow, ticket.state)) return [];
  const previous = new Map<string, string>([[ticket.state, ""]]);
  const queue = [ticket.state];
  while (queue.length > 0) {
    const state = queue.shift() ?? "";
    for (const next of visibleTransitions(workflow, { type: ticket.type, state })) {
      if (previous.has(next)) continue;
      previous.set(next, state);
      if (isClosedState(workflow, next)) {
        const path = [next];
        let step = state;
        while (step !== ticket.state) {
          path.unshift(step);
          step = previous.get(step) ?? ticket.state;
        }
        return path;
      }
      queue.push(next);
    }
  }
  return [];
}

/** Cases: the work item types with the context tabs and the summary strip. */
const CASE_TYPES: ReadonlySet<Ticket["type"]> = new Set(["incident", "threat_hunt", "problem"]);

export function isCase(type: Ticket["type"]): boolean {
  return CASE_TYPES.has(type);
}

/** Requests and reviews: the types that go through the request workflow with approvals. */
const REQUEST_TYPES: ReadonlySet<Ticket["type"]> = new Set([
  "firewall_change",
  "firewall_request",
  "rule_recertification",
  "access_request",
  "joiner",
  "mover",
  "leaver",
  "access_review",
  "service_request",
]);

export function isRequest(type: Ticket["type"]): boolean {
  return REQUEST_TYPES.has(type);
}
