"""ADR 0023 A2 limits of comment attachments, beyond the shared fixtures.

The fixtures (``fixtures.json``) stay small, so the cases that need megabytes are built
here: an oversized file, exactly the limit, and a comment over 20 MiB together.
"""

import base64
import json

import pytest
from pydantic import ValidationError

from vibesoar_contracts.activity import (
    ATTACHMENT_MEDIA_TYPES,
    MAX_ATTACHMENT_BASE64,
    MAX_ATTACHMENT_BYTES,
    MAX_ATTACHMENTS,
    MAX_COMMENT_ATTACHMENT_BYTES,
    ActivityEntry,
    AttachmentKind,
    AttachmentRefusal,
    AttachmentScanStatus,
    AttachmentUpload,
    CommentCreate,
    file_name_problem,
)
from vibesoar_contracts.fixtures import ACTIVITY_COMMENT, VALID
from vibesoar_contracts.routes import ROUTES

MIB = 1024 * 1024


def upload(size: int, name: str = "report.pdf") -> AttachmentUpload:
    return AttachmentUpload(file_name=name, content_base64=base64.b64encode(b"%" * size).decode())


def test_a_file_of_exactly_10_mib_is_accepted() -> None:
    item = upload(MAX_ATTACHMENT_BYTES)
    assert item.size == MAX_ATTACHMENT_BYTES
    assert len(item.content()) == MAX_ATTACHMENT_BYTES
    assert len(item.content_base64) == MAX_ATTACHMENT_BASE64


def test_an_oversized_file_is_refused() -> None:
    with pytest.raises(ValidationError, match="attachment_too_large"):
        upload(MAX_ATTACHMENT_BYTES + 1)


def test_the_decoded_size_counts_the_padding() -> None:
    for size in (1, 2, 3, 4, 5):
        assert upload(size).size == size


def test_a_sixth_file_is_refused() -> None:
    files = [upload(10, f"r{n}.pdf") for n in range(MAX_ATTACHMENTS)]
    assert len(CommentCreate(text_md="x", attachments=files).attachments) == 5
    with pytest.raises(ValidationError, match="at most 5"):
        CommentCreate(text_md="x", attachments=[*files, upload(10, "r5.pdf")])


def test_a_comment_holds_at_most_20_mib_together() -> None:
    two = [upload(MAX_ATTACHMENT_BYTES, f"r{n}.pdf") for n in range(2)]
    assert sum(a.size for a in CommentCreate(text_md="x", attachments=two).attachments) == (
        MAX_COMMENT_ATTACHMENT_BYTES
    )
    with pytest.raises(ValidationError, match="attachment_too_large"):
        CommentCreate(text_md="x", attachments=[*two, upload(1, "r2.pdf")])


@pytest.mark.parametrize(
    "name",
    [
        "a/b.pdf",
        "a\\b.pdf",
        "..",
        "../etc.pdf",
        "a..pdf",
        "a\x00.pdf",
        "a\x1f.pdf",
        "a\x7f.pdf",
        "a\x9b.pdf",
        "a\u200b.pdf",
        "invoice\u202egpj.exe",
        "a\u2066.pdf",
        "\ufeffa.pdf",
        "x" * 121,
    ],
)
def test_a_name_with_a_separator_dots_or_a_control_character_is_refused(name: str) -> None:
    assert file_name_problem(name) is not None
    with pytest.raises(ValidationError):
        upload(10, name)


@pytest.mark.parametrize("name", ["a.pdf", "Bericht Z\u00fcrich (v2).docx", "x" * 116 + ".pdf"])
def test_ordinary_names_are_accepted(name: str) -> None:
    assert file_name_problem(name) is None
    assert upload(10, name).file_name == name


def test_existing_comment_requests_validate_and_serialize_unchanged() -> None:
    for body in (
        {"textMd": "Isolation confirmed."},
        {"textMd": "Thank you.", "visibility": "requester"},
    ):
        parsed = CommentCreate.model_validate_json(json.dumps(body))
        assert parsed.attachments == []
        assert parsed.model_dump(mode="json") == {"visibility": "internal", **body}


def test_an_entry_without_files_answers_an_empty_list() -> None:
    """Wire-visible: every ActivityEntry now carries ``attachments`` (read only)."""
    entry = ActivityEntry.model_validate(ACTIVITY_COMMENT)
    assert entry.model_dump(mode="json")["attachments"] == []


def test_value_sets_are_those_of_adr_0023() -> None:
    assert [k.value for k in AttachmentKind] == ["image", "document"]
    assert [s.value for s in AttachmentScanStatus] == [
        "not_needed",
        "scanning",
        "clean",
        "infected",
        "failed",
    ]
    assert {r.value for r in AttachmentRefusal} == {
        "attachment_type_refused",
        "attachment_too_large",
        "attachment_reference_unknown",
        "attachment_scanner_missing",
        "attachment_not_available",
    }


def test_the_download_route_serves_only_the_stored_types() -> None:
    (route,) = [r for r in ROUTES if r.operation_id == "getAttachment"]
    assert route.method == "GET"
    assert route.full_path == "/api/v1/tickets/{ticketId}/attachments/{attachmentId}"
    assert route.media_types == ATTACHMENT_MEDIA_TYPES
    assert not {"image/svg+xml", "text/html", "application/xml", "text/xml"} & set(
        route.media_types
    )
    assert 409 in route.all_errors


def test_the_upload_fixtures_stay_small() -> None:
    """``fixtures.json`` is shared with the web tests; megabytes belong in this file."""
    total = sum(len(json.dumps(x)) for x in VALID[AttachmentUpload])
    assert total < 4096
