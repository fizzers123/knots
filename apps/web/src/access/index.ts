/**
 * Public surface of the privileged access feature (VS-036). See README.md.
 */
export { AccessCard } from "./AccessCard";
export type { AccessCardProps } from "./AccessCard";
export { ConnectControl } from "./ConnectControl";
export type { ConnectControlProps } from "./ConnectControl";
export { RailAccess } from "./RailAccess";
export type { RailAccessProps } from "./RailAccess";
export { AccessPollingProvider, invalidateAccessSessions, useAccessSessions } from "./hooks";
export { accessSessionsQueryKey, accessSessionsQueryOptions } from "./api";
export type { AccessSession, AccessTarget, PollIntervals } from "./sessions";
