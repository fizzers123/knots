import type { FeatureMessages } from "../i18n";

export const messages = {
  en: {
    "activity.title": "Activity",
    "activity.keys": "c to comment",
    "activity.filter.label": "Show",
    "activity.filter.all": "All activity",
    "activity.filter.comments": "Comments only",
    "activity.filter.history": "History only",
    "activity.empty.all": "No activity yet.",
    "activity.empty.comments": "No comments yet.",
    "activity.empty.history": "No history yet.",
    "activity.error": "The activity feed could not be loaded.",
    "activity.loadMore": "Show older activity",
    "activity.loadingMore": "Loading older activity…",
    "activity.system": "KNOTS",
    "activity.systemInitials": "VS",
    "activity.systemNote": "System note",
    "activity.comment": "Comment by {author}",
    "activity.edited": "edited",
    "activity.editedAt": "Edited {time}",
    "activity.restricted": "Contains client identifying data",

    "activity.markdown.taskDone": "Task done",
    "activity.markdown.taskOpen": "Task open",

    "activity.composer.label": "Add a comment",
    "activity.composer.tabs": "Comment editor",
    "activity.composer.write": "Write",
    "activity.composer.preview": "Preview",
    "activity.composer.placeholder": "Write a comment. Markdown is supported.",
    "activity.composer.hint": "Markdown supported. Press Ctrl+Enter to send.",
    "activity.composer.toolbar": "Formatting",
    "activity.composer.format.bold": "Bold (Ctrl+B)",
    "activity.composer.format.italic": "Italic (Ctrl+I)",
    "activity.composer.format.code": "Code",
    "activity.composer.format.link": "Link",
    "activity.composer.format.list": "Bulleted list",
    "activity.composer.format.taskList": "Task list",
    "activity.composer.format.quote": "Quote",
    "activity.composer.previewEmpty": "Nothing to preview.",
    "activity.composer.previewLoading": "Rendering preview…",
    "activity.composer.previewError": "The preview could not be rendered.",
    "activity.composer.send": "Comment",
    "activity.composer.sending": "Sending…",
    "activity.composer.sent": "Comment added.",
    "activity.composer.tooLong": "A comment can have at most {max} characters.",
    "activity.composer.error": "The comment could not be saved. Try again.",
    "activity.composer.rateLimited":
      "Too many comments in a short time. Wait a minute and try again.",
    "activity.composer.forbidden": "You are not allowed to comment on this work item.",
    "activity.composer.sentWithFiles.one": "Comment added with 1 file.",
    "activity.composer.sentWithFiles.other": "Comment added with {count} files.",
    "activity.composer.preparing": "Preparing file {done} of {total}…",
    "activity.composer.uploading": "Uploading…",

    "activity.attachments.attach": "Attach files",
    "activity.attachments.limits":
      "Paste, drop or attach screenshots and documents: up to 5 files, 10 MB each.",
    "activity.attachments.checking": "Checking files…",
    "activity.attachments.list": "Files to attach",
    "activity.attachments.remove": "Remove {name}",
    "activity.attachments.removed": "Removed {name}.",
    "activity.attachments.attached.one": "1 file attached.",
    "activity.attachments.attached.other": "{count} files attached.",
    "activity.attachments.dismiss": "Dismiss",
    "activity.attachments.dropHint": "Drop files to attach them",
    "activity.attachments.screenshotAlt": "Screenshot {time}",
    "activity.attachments.imageAlt": "Attached image",
    "activity.attachments.referenceUnknown":
      "The text places {name}, which is not attached. Attach the file or remove the reference.",
    "activity.attachments.refused.type":
      "{name} was not attached. Comments keep screenshots and documents. Send a suspicious file to the sandbox from the work item instead.",
    "activity.attachments.refused.type.unnamed":
      "A file was not attached. Comments keep screenshots and documents. Send a suspicious file to the sandbox from the work item instead.",
    "activity.attachments.refused.tooLarge":
      "{name} was not attached: a file can have at most 10 MB. Share a smaller export or a part of it.",
    "activity.attachments.refused.tooLarge.unnamed":
      "A file was not attached: a file can have at most 10 MB. Share a smaller export or a part of it.",
    "activity.attachments.refused.empty": "{name} was not attached: the file is empty.",
    "activity.attachments.refused.empty.unnamed": "A file was not attached: the file is empty.",
    "activity.attachments.refused.name": "{name} was not attached: rename the file first.",
    "activity.attachments.refused.name.unnamed":
      "A file was not attached: its name has a slash, '..', a control character or more than 120 characters. Rename it first.",
    "activity.attachments.refused.tooMany":
      "{name} was not attached: a comment takes at most 5 files. Send the others in a second comment.",
    "activity.attachments.refused.tooMany.unnamed":
      "A file was not attached: a comment takes at most 5 files. Send the others in a second comment.",
    "activity.attachments.refused.commentTooLarge":
      "{name} was not attached: a comment's files take at most 20 MB together. Send it in a second comment.",
    "activity.attachments.refused.commentTooLarge.unnamed":
      "A file was not attached: a comment's files take at most 20 MB together. Send it in a second comment.",
    "activity.attachments.refused.unreadable":
      "{name} was not attached: the browser could not read the file.",
    "activity.attachments.refused.unreadable.unnamed":
      "A file was not attached: the browser could not read the file.",
    "activity.attachments.server.typeRefused":
      "A file was refused. Comments keep screenshots and documents. Send a suspicious file to the sandbox from the work item instead.",
    "activity.attachments.server.tooLarge":
      "The files are too large: at most 10 MB per file and 20 MB per comment.",
    "activity.attachments.server.referenceUnknown":
      "The text places a file that is not attached. Attach it or remove the reference.",
    "activity.attachments.server.scannerMissing":
      "Documents cannot be attached right now: no virus scanner is configured. Screenshots still work.",
    "activity.attachments.images": "Attached images",
    "activity.attachments.documents": "Attached files",
    "activity.attachments.openFull": "Open {name} full size",
    "activity.attachments.download": "Download",
    "activity.attachments.downloadNamed": "Download {name}",
    "activity.attachments.scanning": "Scanning…",
    "activity.attachments.blocked": "Blocked: flagged by the virus scanner",
    "activity.attachments.signature": "Signature {signature}",
    "activity.attachments.scanFailed": "Scan failed: held for a platform admin",
    "activity.attachments.sha256": "SHA-256",
    "activity.attachments.copyHash": "Copy the SHA-256 of {name}",
    "activity.attachments.hashCopied": "SHA-256 of {name} copied.",
    "activity.attachments.hashSelect": "The full SHA-256 is shown. Select it and press Ctrl+C.",
  },
} satisfies FeatureMessages;
