/**
 * Public API of the activity feature. The ticket page (VS-032) renders
 * <ActivityFeed ticketId={ticket.id} /> for every ticket type.
 */
export { ActivityFeed, attachmentErrorKey, commentErrorKey } from "./ActivityFeed";
export type { ActivityFeedProps } from "./ActivityFeed";
export { MarkdownComposer } from "./MarkdownComposer";
export type { MarkdownComposerProps } from "./MarkdownComposer";
export { MarkdownHtml } from "./MarkdownHtml";
export type { MarkdownHtmlProps } from "./MarkdownHtml";
export { sanitizeHtml, APP_PATH_RE } from "./sanitize";
export { activityQueryKey, activityQueryOptions, commentBody, previewQueryOptions } from "./api";
export { CommentAttachments } from "./CommentAttachments";
export type { CommentAttachmentsProps } from "./CommentAttachments";
export { ComposerAttachments } from "./ComposerAttachments";
export type { ComposerAttachmentsProps } from "./ComposerAttachments";
export { useAttachments } from "./useAttachments";
export type { AttachmentsState, PendingAttachment, RefusedFile } from "./useAttachments";
export { removeReferences, unknownReferences } from "./attachments";
export type { ActivityEntry } from "./api";
