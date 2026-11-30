import { useMutation, useQueryClient } from "@tanstack/react-query";
import {
  proposeConfigChange,
  schemas,
  type ConfigDomainId,
  type ConfigProposal,
} from "@vibesoar/contracts-ts";

import { ApiError } from "../../shell/api";
import { call, checked, configErrorKey, configQueryKey } from "../api";

/**
 * The matrix editor's one write (CF-031): `POST /config/{domain}/proposals`. The body is
 * checked with the contract's zod schema before it is sent, the answer validated with its
 * own; error bodies are reduced to their code and `details.reason`.
 */
type Parsed<S extends { parse: (input: unknown) => unknown }> = ReturnType<S["parse"]>;

export type ProposalResult = Parsed<typeof schemas.ProposeConfigChangeResponse>;
export type ProposalCheck = NonNullable<ProposalResult["checks"]>[number];
export type ProposalFailure = NonNullable<ProposalCheck["failures"]>[number];

/** A committed proposal is a new version: the lists and the domain change. */
export function useProposeChange() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ domain, body }: { domain: ConfigDomainId; body: ConfigProposal }) =>
      call(
        proposeConfigChange(domain, checked(schemas.ProposeConfigChangeBody, body)),
        schemas.ProposeConfigChangeResponse,
      ),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: configQueryKey }),
  });
}

const EDITOR_REASONS: ReadonlySet<string> = new Set([
  "stale_base",
  "no_change",
  "not_a_document",
  "author_unmapped",
]);

/** Catalog key explaining a failed proposal; a 404 means the switch is off. */
export function proposalErrorKey(error: unknown): string {
  if (error instanceof ApiError && error.kind === "http") {
    if (error.reason !== undefined && EDITOR_REASONS.has(error.reason)) {
      return `config.editor.refusal.${error.reason}`;
    }
    if (error.status === 404) return "config.editor.switchedOff";
  }
  return configErrorKey(error);
}

/** The failures of every check that did not pass: schema paths and case ids only. */
export function failuresOf(result: ProposalResult): ProposalFailure[] {
  return (result.checks ?? []).flatMap((check) => (check.passed ? [] : (check.failures ?? [])));
}
