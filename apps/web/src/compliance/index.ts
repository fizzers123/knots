/**
 * Public surface of the compliance feature for other features (the ticket view).
 */
export { ReportingCard } from "./ReportingCard";
export type { ReportingCardProps } from "./ReportingCard";
export { obligationsQueryOptions, deadlinesQueryOptions, regimesQueryOptions } from "./queries";
export { formatRemaining, remaining, useNow } from "./time";
export { reportingSummary, URGENT_MINUTES } from "./summary";
export type { ReportingSummary } from "./summary";
export { NotRequired, MetLate, isMetLate, useDispensationReason } from "./notRequired";
export type { Dispensation } from "./notRequired";
