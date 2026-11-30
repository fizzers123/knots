"""Comments with files (ADR 0023): one mutation, the download route, who sees what.

Every request runs as ``app_rw``, so the row level security of ``comment_attachments``
(migration 0026) takes part in every test.
"""

import base64
import hashlib
import io
import json
import logging

import pytest
import structlog
from PIL import ExifTags, Image
from sqlalchemy import Engine, text

from vibesoar_api.activity import attachments
from vibesoar_api.activity.attachments import get_documents_accepted
from vibesoar_api.activity.ratelimit import RateLimiter, get_rate_limiter
from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.activity import (
    ActivityEntry,
    AttachmentKind,
    AttachmentMediaType,
    CommentAttachment,
)
from vibesoar_contracts.enums import Classification, Role
from vibesoar_contracts.routes import API_PREFIX
from vibesoar_db.models import CommentAttachment as AttachmentRow
from vibesoar_db.rls import apply_system_scope_sync
from vibesoar_markdown import ATTACHMENT_SRC_RE
from vibesoar_markdown.checks import inert_problems
from vibesoar_markdown.references import ATTACHMENT_PATH_PREFIX
from vibesoar_policy import CID_MASK

from .helpers import SET_ROLE_APP_RW, Harness, principal

TICKET = "SEC-INC-48213"
CONFIDENTIAL = "SEC-INC-40001"
CID_TICKET = "SEC-INC-47702"
REQUEST = "FW-REQ-31402"
MARKED_NAME = "zz-file-name-marker.png"
"""A file name that must never show up in a log line, an event or a notification."""
DOC_NAME = "zz-document-marker.pdf"
CONTENT_MARKER = b"zz-content-marker-0412"
CLEARED = principal(max_classification=Classification.CID)
CONFIDENTIAL_READER = principal(max_classification=Classification.CONFIDENTIAL)
AUDITOR = principal("aaudit", frozenset({Role.AUDITOR}))
REQUESTER = principal("jmeier", frozenset({Role.EMPLOYEE}), group_ids=frozenset())


@pytest.fixture
def as_app_rw() -> bool:
    return True


@pytest.fixture
def scanner(api: Harness) -> Harness:
    """A scanner is configured (``VIBESOAR_ATTACHMENT_SCANNER=mock``): documents allowed."""
    api.app.dependency_overrides[get_documents_accepted] = lambda: True
    return api


def png_with_gps(size: tuple[int, int] = (64, 48)) -> bytes:
    """A screenshot as a phone would save it: EXIF with a fictional camera and position,
    and ``CONTENT_MARKER`` appended as a payload that re-encoding drops."""
    exif = Image.Exif()
    exif[ExifTags.Base.Model] = "Example Camera 7"
    exif.get_ifd(ExifTags.IFD.GPSInfo).update(
        {1: "N", 2: (47.0, 21.0, 0.0), 3: "E", 4: (8.0, 32.0, 0.0)}
    )
    out = io.BytesIO()
    Image.new("RGB", size, "#3366cc").save(out, format="PNG", exif=exif)
    return out.getvalue() + CONTENT_MARKER


def pdf() -> bytes:
    return (
        b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
        b"2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\n% " + CONTENT_MARKER + b"\nendobj\n"
        b"trailer\n<< /Root 1 0 R >>\n%%EOF\n"
    )


def upload(name: str, data: bytes, media_type: str = "") -> dict[str, str]:
    return {
        "fileName": name,
        "mediaType": media_type,
        "contentBase64": base64.b64encode(data).decode(),
    }


SCREENSHOT_TEXT = f"Console ![Screenshot 14:32](attachment:{MARKED_NAME}) and the report."


def post(
    api: Harness,
    files: list[dict[str, str]],
    text_md: str = SCREENSHOT_TEXT,
    ticket: str = TICKET,
    **extra: str,
) -> dict[str, object]:
    response = api.client.post(
        f"/api/v1/tickets/{ticket}/comments",
        json={"textMd": text_md, "attachments": files, **extra},
    )
    assert response.status_code == 201, response.text
    data: dict[str, object] = response.json()
    return data


def image_and_pdf(api: Harness, ticket: str = TICKET, **extra: str) -> ActivityEntry:
    data = post(
        api,
        [upload(MARKED_NAME, png_with_gps(), "image/png"), upload(DOC_NAME, pdf())],
        ticket=ticket,
        **extra,
    )
    return ActivityEntry.model_validate(data)


def download_url(ticket: str, attachment_id: str) -> str:
    return f"/api/v1/tickets/{ticket}/attachments/{attachment_id}"


def scalar(engine: Engine, sql: str, **params: object) -> object:
    with engine.connect() as conn:
        return conn.execute(text(sql), params).scalar_one()


def mark_clean(engine: Engine, attachment_id: str) -> None:
    """What the worker does after a clean scan (AT-004): system scope, as ``app_rw``."""
    with engine.begin() as conn:
        conn.execute(SET_ROLE_APP_RW)
        apply_system_scope_sync(conn)
        conn.execute(
            text("UPDATE comment_attachments SET scan_status = 'clean' WHERE id = :i"),
            {"i": attachment_id},
        )


def by_kind(entry: ActivityEntry) -> tuple[CommentAttachment, CommentAttachment]:
    [image] = [a for a in entry.attachments if a.kind == "image"]
    [document] = [a for a in entry.attachments if a.kind == "document"]
    return image, document


def test_an_image_and_a_pdf_are_one_audit_record_and_one_activity_entry(
    scanner: Harness, seeded: Engine
) -> None:
    entry = image_and_pdf(scanner)
    image, document = by_kind(entry)

    assert scalar(seeded, "SELECT count(*) FROM activity_entries") == 1
    assert scalar(seeded, "SELECT count(*) FROM comment_attachments") == 2
    with seeded.connect() as conn:
        events = conn.execute(text("SELECT event_type, payload FROM outbox")).all()
    [(event_type, payload)] = events
    assert event_type == "comment.created"
    assert payload["entryId"] == entry.id
    assert payload["attachmentCount"] == 2
    assert payload["attachments"] == [
        {
            "id": a.id,
            "kind": a.kind.value,
            "sizeBytes": a.size_bytes,
            "sha256": a.sha256,
            "scanStatus": a.scan_status.value,
        }
        for a in (image, document)
    ]
    assert MARKED_NAME not in json.dumps(payload)
    assert DOC_NAME not in json.dumps(payload)
    files_in_upload_order = [MARKED_NAME, DOC_NAME]
    assert [a.file_name for a in entry.attachments] == files_in_upload_order
    image_placed_in_text = download_url(TICKET, image.id)
    assert f'<img src="{image_placed_in_text}" alt="Screenshot 14:32">' in entry.html
    assert inert_problems(entry.html, attachments_of=TICKET) == []
    text_as_written_with_attachment_names = SCREENSHOT_TEXT
    assert entry.text_md == text_as_written_with_attachment_names


def test_the_document_is_queued_for_the_worker_in_the_same_transaction(
    scanner: Harness, seeded: Engine
) -> None:
    image, document = by_kind(image_and_pdf(scanner))
    with seeded.connect() as conn:
        jobs = conn.execute(
            text(
                "SELECT queue_name, task_name, queueing_lock, args FROM procrastinate_jobs "
                "WHERE task_name = :t AND args ->> 'attachment_id' IN (:i, :d)"
            ),
            {"t": attachments.SCAN_TASK, "i": image.id, "d": document.id},
        ).all()
    assert [tuple(j) for j in jobs] == [
        (
            "attachments",
            "vibesoar.attachments.scan_attachment",
            f"scan:{document.id}:{document.sha256}",
            {"attachment_id": document.id},
        )
    ]


def test_a_refused_file_refuses_the_whole_comment(scanner: Harness, seeded: Engine) -> None:
    response = scanner.client.post(
        f"/api/v1/tickets/{TICKET}/comments",
        json={
            "textMd": "two files",
            "attachments": [
                upload("fine.png", png_with_gps()),
                upload("tool.exe.png", b"MZ\x90\x00" + b"\x00" * 64),
            ],
        },
    )
    assert response.status_code == 422
    assert response.json()["details"] == {
        "field": "attachments",
        "index": 1,
        "reason": "attachment_type_refused",
    }
    assert "sandbox" in response.json()["message"]
    assert "tool.exe" not in response.text
    assert scalar(seeded, "SELECT count(*) FROM activity_entries") == 0
    assert scalar(seeded, "SELECT count(*) FROM comment_attachments") == 0
    assert scalar(seeded, "SELECT count(*) FROM outbox") == 0


@pytest.mark.parametrize(
    ("name", "data", "declared"),
    [
        ("drawing.svg", b'<svg xmlns="http://www.w3.org/2000/svg"></svg>', "image/svg+xml"),
        ("page.html", b"<!doctype html><script>alert(1)</script>", "text/html"),
        pytest.param("report.pdf", png_with_gps(), "", id="a-png-named-pdf"),
        pytest.param("shot.png", png_with_gps(), "application/pdf", id="declared-type-disagrees"),
    ],
)
def test_types_are_refused_by_content(
    scanner: Harness, name: str, data: bytes, declared: str
) -> None:
    response = scanner.client.post(
        f"/api/v1/tickets/{TICKET}/comments",
        json={"textMd": "x", "attachments": [upload(name, data, declared)]},
    )
    assert response.status_code == 422, response.text
    assert response.json()["details"]["reason"] == "attachment_type_refused"


def test_without_a_scanner_documents_are_refused_and_images_accepted(
    api: Harness, seeded: Engine
) -> None:
    response = api.client.post(
        f"/api/v1/tickets/{TICKET}/comments",
        json={"textMd": "report", "attachments": [upload(DOC_NAME, pdf())]},
    )
    assert response.status_code == 422
    assert response.json()["details"] == {
        "field": "attachments",
        "index": 0,
        "reason": "attachment_scanner_missing",
    }
    assert scalar(seeded, "SELECT count(*) FROM activity_entries") == 0
    entry = ActivityEntry.model_validate(post(api, [upload(MARKED_NAME, png_with_gps())]))
    assert [a.kind for a in entry.attachments] == ["image"]


def test_the_default_settings_accept_no_documents(api: Harness) -> None:
    """Deny by default: ``VIBESOAR_ATTACHMENT_SCANNER`` unset means ``none``."""
    assert getattr(api.app.state, attachments.STATE_KEY) is False


def test_an_unknown_attachment_reference_is_refused(scanner: Harness, seeded: Engine) -> None:
    response = scanner.client.post(
        f"/api/v1/tickets/{TICKET}/comments",
        json={
            "textMd": "![x](attachment:zz-not-attached.png)",
            "attachments": [upload(MARKED_NAME, png_with_gps())],
        },
    )
    assert response.status_code == 422
    assert response.json()["details"] == {
        "field": "textMd",
        "reason": "attachment_reference_unknown",
    }
    assert "zz-not-attached" not in response.text
    without_files = scanner.client.post(
        f"/api/v1/tickets/{TICKET}/comments", json={"textMd": "[x](attachment:a.pdf)"}
    )
    assert without_files.json()["details"]["reason"] == "attachment_reference_unknown"
    assert scalar(seeded, "SELECT count(*) FROM activity_entries") == 0


def test_an_edit_keeps_the_files_and_may_place_only_them(scanner: Harness) -> None:
    entry = image_and_pdf(scanner)
    url = f"/api/v1/tickets/{TICKET}/comments/{entry.id}"
    edited = scanner.client.patch(url, json={"textMd": f"Now: ![s](attachment:{MARKED_NAME})"})
    assert edited.status_code == 200, edited.text
    assert [a.id for a in ActivityEntry.model_validate(edited.json()).attachments] == [
        a.id for a in entry.attachments
    ]
    assert "<img" in edited.json()["html"]
    unknown = scanner.client.patch(url, json={"textMd": "![s](attachment:other.png)"})
    assert unknown.status_code == 422
    assert unknown.json()["details"]["reason"] == "attachment_reference_unknown"


def test_the_image_comes_back_re_encoded_without_exif(scanner: Harness) -> None:
    original = png_with_gps()
    image, document = by_kind(image_and_pdf(scanner))
    assert (image.media_type, image.width, image.height) == ("image/png", 64, 48)
    assert image.scan_status == "not_needed"
    assert document.scan_status == "scanning"
    assert document.scanner_signature is None

    response = scanner.client.get(download_url(TICKET, image.id))
    assert response.status_code == 200
    served = response.content
    assert served != original
    assert CONTENT_MARKER not in served
    assert hashlib.sha256(served).hexdigest() == image.sha256
    assert len(served) == image.size_bytes
    decoded = Image.open(io.BytesIO(served))
    assert decoded.format == "PNG"
    assert dict(decoded.getexif()) == {}
    assert "exif" not in decoded.info
    assert b"Example Camera" not in served


def test_a_document_is_served_only_when_clean(scanner: Harness, seeded: Engine) -> None:
    _, document = by_kind(image_and_pdf(scanner))
    url = download_url(TICKET, document.id)
    response = scanner.client.get(url)
    assert response.status_code == 409
    assert response.json()["code"] == "conflict"
    assert response.json()["details"] == {
        "reason": "attachment_not_available",
        "scanStatus": "scanning",
    }
    mark_clean(seeded, document.id)
    served = scanner.client.get(url)
    assert served.status_code == 200
    assert served.content == pdf()
    assert hashlib.sha256(served.content).hexdigest() == document.sha256


def test_the_image_headers_are_exact(scanner: Harness) -> None:
    image, _ = by_kind(image_and_pdf(scanner))
    headers = scanner.client.get(download_url(TICKET, image.id)).headers
    assert headers["content-type"] == "image/png"
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["cross-origin-resource-policy"] == "same-origin"
    assert headers["cache-control"] == "private, no-store"
    assert headers["content-disposition"] == (
        f"inline; filename=\"{MARKED_NAME}\"; filename*=UTF-8''{MARKED_NAME}"
    )
    assert headers.get_list("content-security-policy") == [headers["content-security-policy"]]


def test_the_document_headers_are_exact(scanner: Harness, seeded: Engine) -> None:
    _, document = by_kind(image_and_pdf(scanner))
    mark_clean(seeded, document.id)
    headers = scanner.client.get(download_url(TICKET, document.id)).headers
    assert headers["content-type"] == "application/pdf"
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["cross-origin-resource-policy"] == "same-origin"
    assert headers["cache-control"] == "private, no-store"
    assert headers["content-disposition"].startswith(f'attachment; filename="{DOC_NAME}"')


def test_the_download_csp_sandboxes_the_file(scanner: Harness) -> None:
    image, _ = by_kind(image_and_pdf(scanner))
    csp = scanner.client.get(download_url(TICKET, image.id)).headers["content-security-policy"]
    directives = [d.strip() for d in csp.split(";")]
    assert directives[:2] == ["sandbox", "default-src 'none'"]


def test_the_route_sets_the_adr_headers_exactly() -> None:
    """What the route hands to the middleware: ADR 0023 A7, exactly."""
    row = AttachmentRow(
        media_type=AttachmentMediaType.TEXT,
        kind=AttachmentKind.DOCUMENT,
        file_name='Q3 "final"; résumé.txt',
    )
    assert attachments.download_headers(row) == {
        "Content-Type": "text/plain; charset=utf-8",
        "Content-Disposition": 'attachment; filename="Q3 _final__ r_sum_.txt"; '
        "filename*=UTF-8''Q3%20%22final%22%3B%20r%C3%A9sum%C3%A9.txt",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "sandbox; default-src 'none'",
        "Cross-Origin-Resource-Policy": "same-origin",
        "Cache-Control": "private, no-store",
    }


def test_the_attachment_url_matches_the_contract_route() -> None:
    assert f"{API_PREFIX}/tickets/" == ATTACHMENT_PATH_PREFIX
    assert ATTACHMENT_SRC_RE.fullmatch(download_url(TICKET, "3c5e7a9b-1d2f-4a6c-8e0b-2d4f6a8c0e1b"))


def test_an_unreadable_comment_or_ticket_answers_404(scanner: Harness) -> None:
    image, _ = by_kind(image_and_pdf(scanner))
    outside_soc_l2 = principal(group_ids=frozenset())
    scanner.as_user(outside_soc_l2)
    assert scanner.client.get(download_url(TICKET, image.id)).status_code == 404
    scanner.as_user(principal("padmin", frozenset({Role.PLATFORM_ADMIN})))
    assert scanner.client.get(download_url(TICKET, image.id)).status_code == 404
    scanner.as_user(principal())
    file_of_another_ticket = download_url(REQUEST, image.id)
    assert scanner.client.get(file_of_another_ticket).status_code == 404
    missing = "00000000-0000-4000-8000-000000000000"
    assert scanner.client.get(download_url(TICKET, missing)).status_code == 404
    assert scanner.client.get(download_url(TICKET, "not-a-uuid")).status_code == 422


def test_an_auditor_reads_the_files_but_cannot_comment(scanner: Harness) -> None:
    image, _ = by_kind(image_and_pdf(scanner))
    scanner.as_user(AUDITOR)
    [entry] = scanner.client.get(f"/api/v1/tickets/{TICKET}/activity").json()["items"]
    assert [a["id"] for a in entry["attachments"]] == [a.id for a in by_kind_list(entry)]
    assert scanner.client.get(download_url(TICKET, image.id)).status_code == 200
    refused = scanner.client.post(
        f"/api/v1/tickets/{TICKET}/comments",
        json={"textMd": "x", "attachments": [upload("a.png", png_with_gps())]},
    )
    assert refused.status_code == 403


def by_kind_list(entry: dict[str, object]) -> list[CommentAttachment]:
    return ActivityEntry.model_validate(entry).attachments


@pytest.fixture
def requester(seeded: Engine) -> None:
    """Jana Meier raised FW-REQ-31402 through the portal."""
    with seeded.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO users (id, display_name, roles, active) "
                "VALUES ('jmeier', 'Jana Meier', ARRAY['employee'], true)"
            )
        )
        conn.execute(
            text("UPDATE tickets SET requester_id = 'jmeier' WHERE id = :t"), {"t": REQUEST}
        )


def test_requester_visibility_shares_the_files_with_the_requester_only(
    scanner: Harness, requester: None
) -> None:
    """Staff stay anonymous in the requester view (L2), also as uploaders; nobody else on
    the requester side reads the files."""
    internal = image_and_pdf(scanner, ticket=REQUEST)
    reply = image_and_pdf(scanner, ticket=REQUEST, visibility="requester")
    [internal_image, _] = internal.attachments
    [reply_image, _] = reply.attachments

    scanner.as_user(REQUESTER)
    items = scanner.client.get(f"/api/v1/tickets/{REQUEST}/activity").json()["items"]
    assert [e["id"] for e in items] == [reply.id]
    files = ActivityEntry.model_validate(items[0]).attachments
    assert [f.id for f in files] == [a.id for a in reply.attachments]
    staff_uploaders_stay_anonymous = {"vibesoar"}
    assert {f.created_by for f in files} == staff_uploaders_stay_anonymous
    assert "rkeller" not in json.dumps(items)
    assert scanner.client.get(download_url(REQUEST, reply_image.id)).status_code == 200
    assert scanner.client.get(download_url(REQUEST, internal_image.id)).status_code == 404

    another_employee = principal("pmuster", frozenset({Role.EMPLOYEE}), group_ids=frozenset())
    scanner.as_user(another_employee)
    assert scanner.client.get(download_url(REQUEST, reply_image.id)).status_code == 404


def test_a_requesters_own_reply_keeps_their_name_on_the_files(
    scanner: Harness, requester: None
) -> None:
    scanner.as_user(REQUESTER)
    reply = ActivityEntry.model_validate(
        post(scanner, [upload(MARKED_NAME, png_with_gps())], ticket=REQUEST)
    )
    assert reply.visibility == "requester"
    items = scanner.client.get(f"/api/v1/tickets/{REQUEST}/activity").json()["items"]
    assert ActivityEntry.model_validate(items[0]).attachments[0].created_by == "jmeier"


def test_cid_without_need_to_know_hides_the_files(scanner: Harness) -> None:
    scanner.as_user(CLEARED)
    entry = image_and_pdf(scanner, ticket=CID_TICKET)
    image, _ = by_kind(entry)
    assert scanner.client.get(download_url(CID_TICKET, image.id)).status_code == 200

    soc_l2_reads_its_cid_ticket_masked = principal()
    scanner.as_user(soc_l2_reads_its_cid_ticket_masked)
    response = scanner.client.get(f"/api/v1/tickets/{CID_TICKET}/activity")
    [masked] = response.json()["items"]
    assert masked["textMd"] == CID_MASK
    assert masked["attachments"] == []
    assert image.id not in response.text
    assert MARKED_NAME not in response.text
    assert scanner.client.get(download_url(CID_TICKET, image.id)).status_code == 404


def read_events(engine: Engine) -> list[dict[str, object]]:
    """The ``attachment.read`` payloads, each already processed: for the audit writer
    only, never an activity note."""
    with engine.connect() as conn:
        rows = conn.execute(
            text(
                "SELECT payload, activity_processed_at IS NOT NULL FROM outbox "
                "WHERE event_type = 'attachment.read' ORDER BY id"
            )
        ).all()
    assert all(processed for _, processed in rows)
    return [dict(payload) for payload, _ in rows]


@pytest.mark.parametrize(
    ("ticket", "caller"),
    [(CONFIDENTIAL, CONFIDENTIAL_READER), (CID_TICKET, CLEARED)],
)
def test_a_download_on_a_confidential_or_cid_ticket_writes_one_audit_read_record(
    scanner: Harness, seeded: Engine, ticket: str, caller: Principal
) -> None:
    scanner.as_user(caller)
    image, _ = by_kind(image_and_pdf(scanner, ticket=ticket))
    assert scanner.client.get(download_url(ticket, image.id)).status_code == 200
    [payload] = read_events(seeded)
    assert payload == {
        "ticketId": ticket,
        "entryId": image.entry_id,
        "attachmentId": image.id,
        "kind": "image",
        "sizeBytes": image.size_bytes,
        "sha256": image.sha256,
        "scanStatus": "not_needed",
        "policyVersion": "code",
    }
    only_the_comment_no_note = 1
    assert scalar(seeded, "SELECT count(*) FROM activity_entries") == only_the_comment_no_note


def test_a_download_on_an_internal_ticket_is_not_audited(scanner: Harness, seeded: Engine) -> None:
    image, _ = by_kind(image_and_pdf(scanner))
    assert scanner.client.get(download_url(TICKET, image.id)).status_code == 200
    assert read_events(seeded) == []


def test_a_refused_download_writes_no_read_record(scanner: Harness, seeded: Engine) -> None:
    scanner.as_user(CLEARED)
    _, document = by_kind(image_and_pdf(scanner, ticket=CID_TICKET))
    assert scanner.client.get(download_url(CID_TICKET, document.id)).status_code == 409
    assert read_events(seeded) == []


def test_a_comment_with_files_counts_once_and_against_the_byte_budget(scanner: Harness) -> None:
    limiter = RateLimiter(limits={"comment": 2, "preview": 1}, byte_budget=2 * len(pdf()))
    scanner.app.dependency_overrides[get_rate_limiter] = lambda: limiter
    files = [upload(DOC_NAME, pdf())]
    assert (
        scanner.client.post(
            f"/api/v1/tickets/{TICKET}/comments", json={"textMd": "1", "attachments": files}
        ).status_code
        == 201
    )
    over = scanner.client.post(
        f"/api/v1/tickets/{TICKET}/comments",
        json={"textMd": "2", "attachments": [*files, upload("b.pdf", pdf())]},
    )
    assert over.status_code == 429
    assert over.json()["code"] == "rate_limited"
    assert over.json()["details"]["retryAfterSeconds"] >= 1
    third_comment_after_two_with_files = scanner.client.post(
        f"/api/v1/tickets/{TICKET}/comments", json={"textMd": "3"}
    )
    assert third_comment_after_two_with_files.status_code == 429


def test_the_byte_budget_frees_up_after_the_window() -> None:
    now = [0.0]
    limiter = RateLimiter(byte_budget=100, byte_window_seconds=3600, clock=lambda: now[0])
    limiter.charge_bytes("rkeller", 60)
    with pytest.raises(Exception, match="attachment bytes"):
        limiter.charge_bytes("rkeller", 60)
    another_users_budget = "avogel"
    limiter.charge_bytes(another_users_budget, 60)
    now[0] = 3600.5
    limiter.charge_bytes("rkeller", 60)
    limiter.charge_bytes("rkeller", 0)


def test_no_file_name_or_content_in_logs_events_or_notifications(
    scanner: Harness, seeded: Engine, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    body = f"@avogel see ![s](attachment:{MARKED_NAME})"
    with structlog.testing.capture_logs() as events:
        entry = ActivityEntry.model_validate(
            post(scanner, [upload(MARKED_NAME, png_with_gps()), upload(DOC_NAME, pdf())], body)
        )
        scanner.client.get(f"/api/v1/tickets/{TICKET}/activity")
        for attachment in entry.attachments:
            scanner.client.get(download_url(TICKET, attachment.id))
        scanner.client.post(
            f"/api/v1/tickets/{TICKET}/comments",
            json={
                "textMd": "x",
                "attachments": [upload("zz-refused-marker.png", b"MZ" + b"\0" * 64)],
            },
        )
    refusal_logged_as_a_code = any(e.get("event") == "attachment.refused" for e in events)
    assert refusal_logged_as_a_code
    lines = [json.dumps(e, default=str) for e in events]
    lines += [r.getMessage() + json.dumps(r.__dict__, default=str) for r in caplog.records]
    with seeded.connect() as conn:
        notifications = conn.execute(text("SELECT * FROM notifications")).all()
        outbox = conn.execute(text("SELECT payload FROM outbox")).all()
    the_mention_of_avogel = 1
    assert len(notifications) == the_mention_of_avogel
    stored = json.dumps([[str(v) for v in n] for n in notifications])
    stored += json.dumps([o[0] for o in outbox])
    for marker in (MARKED_NAME, DOC_NAME, "zz-refused-marker", CONTENT_MARKER.decode()):
        assert marker not in stored, marker
        assert [line for line in lines if marker in line] == [], marker


def test_log_lines_carry_ids_sizes_and_hashes_only(scanner: Harness) -> None:
    with structlog.testing.capture_logs() as events:
        entry = image_and_pdf(scanner)
    stored = [e for e in events if e.get("event") == "activity.attachment_stored"]
    assert {e["attachment_id"] for e in stored} == {a.id for a in entry.attachments}
    for event in events:
        line = json.dumps(event, default=str)
        assert MARKED_NAME not in line
        assert DOC_NAME not in line
        assert CONTENT_MARKER.decode() not in line
    assert set(stored[0]) == {
        "event",
        "log_level",
        "ticket_id",
        "entry_id",
        "attachment_id",
        "kind",
        "size",
        "sha256",
        "scan_status",
    }
