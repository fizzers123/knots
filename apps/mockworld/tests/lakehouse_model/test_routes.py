"""LY-030 acceptance: the routes. An unregistered statement is 400 without an echo,
another tenant's volume is unreachable, a token of another product is refused, and
``EXTERNAL_LINKS`` is refused. Plus the OAuth M2M route and the Statement API's shapes."""

import json
from collections.abc import AsyncIterator
from datetime import timedelta
from pathlib import Path

import httpx

from vibesoar_connectors_mock.databricks import registered, statement_text
from vibesoar_connectors_mock.remote.wire import (
    DATABRICKS,
    HUNTER,
    LAKEHOUSE_WAREHOUSE_ID,
    SHIPPER,
    TENANT_HEADER,
    token_ref,
)
from vibesoar_mockworld.lakehouse_fixture import LakehouseWorld, lakehouse_world
from vibesoar_mockworld.settings import MockWorldSettings

from .conftest import (
    MARKER,
    START,
    admin_token,
    bearer,
    ndjson_gz,
    put,
    rows_at,
    rows_of,
    ship,
)

HOUR = START.replace(minute=0) - timedelta(hours=2)


def _statement(text: str, **extra: object) -> dict[str, object]:
    return {"warehouse_id": LAKEHOUSE_WAREHOUSE_ID, "statement": text, **extra}


async def _post(lakehouse: LakehouseWorld, body: dict[str, object], token: str) -> httpx.Response:
    async with lakehouse.client() as http:
        return await http.post(DATABRICKS.statements_path, json=body, headers=bearer(token))


async def test_an_unregistered_statement_is_refused_without_echoing_it(
    lakehouse: LakehouseWorld,
) -> None:
    token = await lakehouse.access_token()
    for text in (
        f"SELECT * FROM knots_prod.bronze.events WHERE payload LIKE '%{MARKER}%'",  # noqa: S608 - the refused probe
        f"DROP TABLE knots_prod.bronze.events -- {MARKER}",
        statement_text("bronze.count_all", "knots_prod") + f" ; SELECT '{MARKER}'",
        statement_text("bronze.count_all", "knots_prod").lower() + f" /* {MARKER} */",
    ):
        answer = await _post(lakehouse, _statement(text), token)
        assert answer.status_code == 400
        assert answer.json() == {
            "error_code": "INVALID_PARAMETER_VALUE",
            "message": "the statement is not registered",
        }
        assert MARKER not in answer.text


async def test_external_links_and_other_formats_are_refused(lakehouse: LakehouseWorld) -> None:
    token = await lakehouse.access_token()
    text = statement_text("bronze.count_all", "knots_prod")
    links = await _post(lakehouse, _statement(text, disposition="EXTERNAL_LINKS"), token)
    assert links.status_code == 400
    assert links.json()["error_code"] == "INVALID_PARAMETER_VALUE"
    assert "EXTERNAL_LINKS" in links.json()["message"]
    for extra in ({"format": "ARROW_STREAM"}, {"format": "CSV"}, {"disposition": "OTHER"}):
        answer = await _post(lakehouse, _statement(text, **extra), token)
        assert answer.status_code == 400, extra
    ok = await _post(lakehouse, _statement(text), token)
    assert rows_of(ok) == [["0"]]


async def test_another_tenants_volume_is_unreachable(lakehouse: LakehouseWorld) -> None:
    """The other tenant's token on this tenant, and this tenant's on PROD, are no
    credential; the other tenant's own volume has no such file; a tenant's client secret
    opens neither PROD's token route nor another tenant's; PROD's volume stays empty."""
    admin = await admin_token(lakehouse)
    async with lakehouse.client() as http:
        made = [
            (await http.post("/_world/tenants", json={}, headers=bearer(admin))).json()
            for _ in range(2)
        ]
    (first, first_tokens), (second, second_tokens) = ((m["tenantId"], m["tokens"]) for m in made)
    assert {SHIPPER.credential, HUNTER.credential} <= set(first_tokens)

    async def token_of(tenant: str, secret: str) -> str:
        form = {
            "grant_type": "client_credentials",
            "client_id": SHIPPER.client_id,
            "client_secret": secret,
        }
        async with lakehouse.client() as http:
            answer = await http.post(
                DATABRICKS.token_path, data=form, headers={TENANT_HEADER: tenant}
            )
        assert answer.status_code == 200, answer.text
        token = answer.json()["access_token"]
        assert isinstance(token, str)
        return token

    rows = rows_at(HOUR, 2)
    path = f"/Volumes/knots_prod/bronze/landing/defender-xdr/{HOUR.date()}/a.ndjson.gz"
    first_token = await token_of(first, first_tokens[SHIPPER.credential])
    second_token = await token_of(second, second_tokens[SHIPPER.credential])
    async with lakehouse.client() as http:
        url = DATABRICKS.file_path(path)
        landed = await http.put(url, content=ndjson_gz(rows), headers=bearer(first_token, first))
        assert landed.status_code == 204
        assert (await http.get(url, headers=bearer(first_token, first))).status_code == 200
        for foreign_token_headers in (
            bearer(second_token, first),
            bearer(first_token),
            bearer(first_token, second),
        ):
            assert (await http.get(url, headers=foreign_token_headers)).status_code == 401
        assert (await http.get(url, headers=bearer(second_token, second))).status_code == 404
        for tenant, secret in (
            (None, first_tokens[SHIPPER.credential]),
            (second, first_tokens[SHIPPER.credential]),
        ):
            form = {
                "grant_type": "client_credentials",
                "client_id": SHIPPER.client_id,
                "client_secret": secret,
            }
            headers = {TENANT_HEADER: tenant} if tenant else {}
            refused = await http.post(DATABRICKS.token_path, data=form, headers=headers)
            assert refused.status_code == 401
    prod_volume_files = lakehouse.model.files()
    assert prod_volume_files == []


async def test_a_token_of_another_product_is_refused(lakehouse: LakehouseWorld) -> None:
    """Another product's token as the client secret gets no access token, and the
    lakehouse's own access token opens no product and no admin route."""
    other = (await lakehouse.secrets.get(token_ref("defender-endpoint"))).get_secret_value()
    admin = await admin_token(lakehouse)
    hunter_secret = await lakehouse.client_secret(HUNTER)
    path = DATABRICKS.file_path("/Volumes/knots_prod/bronze/landing/x/2026-11-03/a.ndjson.gz")
    text = statement_text("bronze.count_all", "knots_prod")
    async with lakehouse.client() as http:
        for token in (other, admin, hunter_secret, await lakehouse.client_secret(SHIPPER)):
            assert (await http.put(path, content=b"x", headers=bearer(token))).status_code == 401
            listed = await http.post(
                DATABRICKS.statements_path, json=_statement(text), headers=bearer(token)
            )
            assert listed.status_code == 401
            assert listed.headers["www-authenticate"].startswith("Bearer")
        for client_id, secret in (
            (SHIPPER.client_id, other),
            (SHIPPER.client_id, hunter_secret),
            ("defender-endpoint", other),
        ):
            form = {
                "grant_type": "client_credentials",
                "client_id": client_id,
                "client_secret": secret,
            }
            refused = await http.post(DATABRICKS.token_path, data=form)
            assert refused.status_code == 401
            assert refused.json()["error"] == "invalid_client"
        token = await lakehouse.access_token()
        assert (await http.get("/mde/api/health", headers=bearer(token))).status_code == 401
        assert (await http.get("/_world/tenants", headers=bearer(token))).status_code == 401


async def test_each_principal_has_its_grants_only(lakehouse: LakehouseWorld) -> None:
    hunter = await lakehouse.access_token(HUNTER)
    shipper = await lakehouse.access_token(SHIPPER)
    landed = await put(
        lakehouse,
        "/Volumes/knots_prod/bronze/landing/x/2026-11-03/a.ndjson.gz",
        b"x",
        principal=HUNTER,
    )
    assert landed.status_code == 403
    assert landed.json()["error_code"] == "PERMISSION_DENIED"
    bronze = await _post(
        lakehouse, _statement(statement_text("bronze.count_all", "knots_prod")), hunter
    )
    assert bronze.status_code == 403
    hunt = statement_text("hunt.sign_ins_of_user")
    params = [
        {"name": "user", "value": "user:jmeier", "type": "STRING"},
        {"name": "since", "value": "2026-01-01T00:00:00Z", "type": "TIMESTAMP"},
        {"name": "until", "value": "2026-11-01T00:00:00Z", "type": "TIMESTAMP"},
    ]
    assert (await _post(lakehouse, _statement(hunt, parameters=params), shipper)).status_code == 403
    assert (await _post(lakehouse, _statement(hunt, parameters=params), hunter)).status_code == 200


async def test_the_token_route_and_the_token_lifetime(lakehouse: LakehouseWorld) -> None:
    secret = await lakehouse.client_secret(SHIPPER)
    async with lakehouse.client() as http:
        answer = await http.post(
            DATABRICKS.token_path,
            data={
                "grant_type": "client_credentials",
                "client_id": SHIPPER.client_id,
                "client_secret": secret,
                "scope": "all-apis",
            },
        )
        assert answer.status_code == 200
        assert answer.headers["cache-control"] == "no-store"
        body = answer.json()
        assert set(body) == {"access_token", "token_type", "expires_in", "scope"}
        assert body["token_type"] == "Bearer"  # noqa: S105 - the scheme
        assert body["expires_in"] == 3600
        assert secret not in answer.text
        for form, status in (
            (
                {"grant_type": "password", "client_id": SHIPPER.client_id, "client_secret": secret},
                400,
            ),
            (
                {
                    "grant_type": "client_credentials",
                    "client_id": SHIPPER.client_id,
                    "client_secret": secret,
                    "scope": "sql",
                },
                400,
            ),
            (
                {
                    "grant_type": "client_credentials",
                    "client_id": SHIPPER.client_id,
                    "client_secret": secret + "x",
                },
                401,
            ),
            ({"grant_type": "client_credentials", "client_id": SHIPPER.client_id}, 401),
        ):
            assert (await http.post(DATABRICKS.token_path, data=form)).status_code == status, form
        basic = httpx.BasicAuth(SHIPPER.client_id, secret)
        assert (
            await http.post(
                DATABRICKS.token_path, data={"grant_type": "client_credentials"}, auth=basic
            )
        ).status_code == 200
        token = body["access_token"]
        text = statement_text("bronze.count_all", "knots_prod")
        ok = await http.post(
            DATABRICKS.statements_path, json=_statement(text), headers=bearer(token)
        )
        assert ok.status_code == 200
        lakehouse.clock.advance(3601)
        expired = await http.post(
            DATABRICKS.statements_path, json=_statement(text), headers=bearer(token)
        )
        assert expired.status_code == 401


async def test_a_tenants_token_route_by_path(lakehouse: LakehouseWorld) -> None:
    """The broker's token request carries no tenant header: the token URL names it."""
    admin = await admin_token(lakehouse)
    async with lakehouse.client() as http:
        made = (await http.post("/_world/tenants", json={}, headers=bearer(admin))).json()
        tenant, secret = made["tenantId"], made["tokens"][SHIPPER.credential]
        form = {
            "grant_type": "client_credentials",
            "client_id": SHIPPER.client_id,
            "client_secret": secret,
        }
        scoped = DATABRICKS.tenant_token_path(tenant)
        answer = await http.post(scoped, data=form)
        assert answer.status_code == 200
        token = answer.json()["access_token"]
        text = statement_text("bronze.count_all", "knots_prod")
        ok = await http.post(
            DATABRICKS.statements_path, json=_statement(text), headers=bearer(token, tenant)
        )
        assert ok.status_code == 200
        on_prod = await http.post(
            DATABRICKS.statements_path, json=_statement(text), headers=bearer(token)
        )
        assert on_prod.status_code == 401
        prod_form = {**form, "client_secret": await lakehouse.client_secret(SHIPPER)}
        assert (await http.post(scoped, data=prod_form)).status_code == 401
        crossed = await http.post(scoped, data=form, headers={TENANT_HEADER: "prod"})
        assert crossed.status_code == 400
        bad = await http.post("/databricks/oidc/tenants/BAD!/v1/token", data=form)
        assert bad.status_code == 400
        gone = await http.post(DATABRICKS.tenant_token_path("t-ffffffffffff"), data=form)
        assert gone.status_code == 401


async def test_the_dev_secret_is_read_on_each_request(lakehouse: LakehouseWorld) -> None:
    old = await lakehouse.client_secret(SHIPPER)
    rotated = "rotated-" + "r" * 40
    values = json.loads(lakehouse.secrets_file.read_text(encoding="utf-8"))
    values[token_ref(SHIPPER.credential)] = rotated
    lakehouse.secrets_file.write_text(json.dumps(values), encoding="utf-8")
    form = {"grant_type": "client_credentials", "client_id": SHIPPER.client_id}
    async with lakehouse.client() as http:
        refused = await http.post(DATABRICKS.token_path, data={**form, "client_secret": old})
        assert refused.status_code == 401
        taken = await http.post(DATABRICKS.token_path, data={**form, "client_secret": rotated})
        assert taken.status_code == 200


async def test_statements_match_after_whitespace_normalisation_only(
    lakehouse: LakehouseWorld,
) -> None:
    token = await lakehouse.access_token()
    original = registered("bronze.count_all", "knots_prod").text
    spaced = "\n\n  " + original.replace(" ", "\n\t  ") + "  \n"
    assert rows_of(await _post(lakehouse, _statement(spaced), token)) == [["0"]]
    changed = original.replace("count(*)", "COUNT(*)")
    assert (await _post(lakehouse, _statement(changed), token)).status_code == 400


async def test_parameters_are_named_and_typed(lakehouse: LakehouseWorld) -> None:
    token = await lakehouse.access_token()
    text = statement_text("bronze.count_before", "knots_prod")
    good = [{"name": "before", "value": "2026-11-03T10:00:00Z", "type": "TIMESTAMP"}]
    assert rows_of(await _post(lakehouse, _statement(text, parameters=good), token)) == [["0"]]
    refusals = {
        "missing": [],
        "string by default": [{"name": "before", "value": "2026-11-03T10:00:00Z"}],
        "not a timestamp": [{"name": "before", "value": MARKER, "type": "TIMESTAMP"}],
        "no value": [{"name": "before", "value": None, "type": "TIMESTAMP"}],
        "unexpected": [*good, {"name": "marker_param", "value": MARKER, "type": "STRING"}],
        "twice": [*good, *good],
        "not a name": [{"name": "Before; DROP", "value": "x", "type": "STRING"}],
    }
    for parameters in refusals.values():
        answer = await _post(lakehouse, _statement(text, parameters=parameters), token)
        assert answer.status_code == 400, parameters
        assert MARKER not in answer.text
        assert "marker_param" not in answer.text
        assert "DROP" not in answer.text


async def test_unknown_fields_and_bad_bodies_are_refused_without_echo(
    lakehouse: LakehouseWorld,
) -> None:
    token = await lakehouse.access_token()
    text = statement_text("bronze.count_all", "knots_prod")
    async with lakehouse.client() as http:
        for body in (
            {**_statement(text), f"x_{MARKER}": 1},
            {"statement": text},
            {**_statement(text), "wait_timeout": f"{MARKER}s"},
        ):
            answer = await http.post(DATABRICKS.statements_path, json=body, headers=bearer(token))
            assert answer.status_code == 400
            assert MARKER not in answer.text
        raw = await http.post(
            DATABRICKS.statements_path,
            content=f"not json {MARKER}".encode(),
            headers={**bearer(token), "Content-Type": "application/json"},
        )
        assert raw.status_code == 400
        assert MARKER not in raw.text
        wrong = await http.post(
            DATABRICKS.statements_path,
            json={**_statement(text), "warehouse_id": "0000000000000000"},
            headers=bearer(token),
        )
        assert wrong.status_code == 404


async def test_results_come_in_chunks_on_the_same_path(tmp_path: Path) -> None:
    lakehouse = lakehouse_world(
        tmp_path, start=START, settings=MockWorldSettings(lakehouse_chunk_rows=2)
    )
    rows = rows_at(HOUR, 5)
    await ship(lakehouse, rows)
    lakehouse.run_ingest()
    window = {
        "source_id": ("STRING", "defender-xdr"),
        "window_start": ("TIMESTAMP", HOUR.isoformat()),
        "window_end": ("TIMESTAMP", (HOUR + timedelta(hours=1)).isoformat()),
        "include_testing": ("BOOLEAN", "false"),
        "after_received_at": ("TIMESTAMP", HOUR.isoformat()),
        "after_id": ("STRING", ""),
        "row_limit": ("INT", "100"),
    }
    answer = await lakehouse.execute("bronze.read_window", window)
    body = answer.json()
    manifest = body["manifest"]
    assert manifest["format"] == "JSON_ARRAY"
    assert manifest["total_row_count"] == 5
    assert manifest["total_chunk_count"] == 3
    assert [c["row_count"] for c in manifest["chunks"]] == [2, 2, 1]
    assert [c["name"] for c in manifest["schema"]["columns"]][:2] == ["id", "source_id"]
    collected = list(body["result"]["data_array"])
    link = body["result"].get("next_chunk_internal_link")
    token = await lakehouse.access_token()
    async with lakehouse.client() as http:
        while link:
            assert link.startswith(DATABRICKS.statements_path + "/" + body["statement_id"])
            chunk = (await http.get(link, headers=bearer(token))).json()
            collected += chunk["data_array"]
            link = chunk.get("next_chunk_internal_link")
        assert sorted(r[0] for r in collected) == sorted(str(r.id) for r in rows)
        hunter = await lakehouse.access_token(HUNTER)
        seen_by_another_principal = await http.get(
            DATABRICKS.statement_path(body["statement_id"]), headers=bearer(hunter)
        )
        assert seen_by_another_principal.status_code == 404
        beyond = await http.get(
            DATABRICKS.chunk_path(body["statement_id"], 3), headers=bearer(token)
        )
        assert beyond.status_code == 404


async def test_an_asynchronous_statement_and_cancel(lakehouse: LakehouseWorld) -> None:
    token = await lakehouse.access_token()
    text = statement_text("bronze.count_all", "knots_prod")
    pending = await _post(lakehouse, _statement(text, wait_timeout="0s"), token)
    body = pending.json()
    assert body["status"]["state"] == "PENDING"
    assert "result" not in body
    async with lakehouse.client() as http:
        done = await http.get(
            DATABRICKS.statement_path(body["statement_id"]), headers=bearer(token)
        )
        assert done.json()["status"]["state"] == "SUCCEEDED"
        assert done.json()["result"]["data_array"] == [["0"]]
        cancelled = await http.post(
            f"{DATABRICKS.statement_path(body['statement_id'])}/cancel",
            headers={**bearer(token), "Content-Length": "0"},
        )
        assert cancelled.status_code == 200
        after = await http.get(
            DATABRICKS.statement_path(body["statement_id"]), headers=bearer(token)
        )
        assert after.json()["status"]["state"] == "CANCELED"


async def test_row_limit_truncates(lakehouse: LakehouseWorld) -> None:
    await ship(lakehouse, rows_at(HOUR, 3))
    lakehouse.run_ingest()
    ids = ",".join(str(r.id) for r in rows_at(HOUR, 1))
    answer = await lakehouse.execute("bronze.held", {"ids": ("STRING", ids)})
    assert rows_of(answer) == []
    window = {
        "source_id": ("STRING", "defender-xdr"),
        "window_start": ("TIMESTAMP", HOUR.isoformat()),
        "window_end": ("TIMESTAMP", (HOUR + timedelta(hours=1)).isoformat()),
        "include_testing": ("BOOLEAN", "false"),
        "after_received_at": ("TIMESTAMP", HOUR.isoformat()),
        "after_id": ("STRING", ""),
        "row_limit": ("INT", "100"),
    }
    limited = await lakehouse.execute("bronze.read_window", window, extra={"row_limit": 2})
    assert limited.json()["manifest"]["truncated"] is True
    assert len(rows_of(limited)) == 2


async def test_files_put_get_head_list_and_their_limits(tmp_path: Path) -> None:
    lakehouse = lakehouse_world(
        tmp_path, start=START, settings=MockWorldSettings(lakehouse_max_file_bytes=2048)
    )
    day = f"/Volumes/knots_prod/bronze/landing/defender-xdr/{HOUR.date()}"
    data = ndjson_gz(rows_at(HOUR, 1))
    assert (await put(lakehouse, f"{day}/a.ndjson.gz", data)).status_code == 204
    again = await put(lakehouse, f"{day}/a.ndjson.gz", data)
    assert again.status_code == 409
    assert again.json()["error_code"] == "ALREADY_EXISTS"
    assert (await put(lakehouse, f"{day}/a.ndjson.gz", data, overwrite=True)).status_code == 204
    too_big = await put(lakehouse, f"{day}/b.ndjson.gz", b"z" * 4096)
    assert too_big.status_code == 413
    for bad in (
        f"{day}/../../../../knots_test/bronze/landing/x",
        "/Volumes/knots_prod/bronze/landing/%2e%2e/x",
        "/Volumes/knots_prod/bronze/landing/a b/x",
    ):
        assert (await put(lakehouse, bad, data)).status_code in {400, 404}, bad
    for unknown in ("/Volumes/other/bronze/landing/x/y", "/Volumes/knots_prod/silver/landing/x"):
        missing = await put(lakehouse, unknown, data)
        assert missing.status_code == 404
        assert missing.json()["error_code"] == "NOT_FOUND"
    token = await lakehouse.access_token()
    async with lakehouse.client() as http:
        got = await http.get(DATABRICKS.file_path(f"{day}/a.ndjson.gz"), headers=bearer(token))
        assert got.status_code == 200
        assert got.content == data
        head = await http.head(DATABRICKS.file_path(f"{day}/a.ndjson.gz"), headers=bearer(token))
        assert head.status_code == 200
        assert head.headers["content-length"] == str(len(data))
        listed = await http.get(
            f"{DATABRICKS.directories_prefix}/Volumes/knots_prod/bronze/landing",
            headers=bearer(token),
        )
        assert listed.json() == {
            "contents": [
                {
                    "path": "/Volumes/knots_prod/bronze/landing/defender-xdr",
                    "name": "defender-xdr",
                    "is_directory": True,
                }
            ]
        }
        absent = await http.get(
            DATABRICKS.file_path(f"{day}/none.ndjson.gz"), headers=bearer(token)
        )
        assert absent.status_code == 404

        async def body_without_content_length() -> AsyncIterator[bytes]:
            yield b"x"

        no_length = await http.put(
            DATABRICKS.file_path(f"{day}/c.ndjson.gz"),
            content=body_without_content_length(),
            headers=bearer(token),
        )
        assert no_length.status_code == 411


async def test_the_volume_cap_counts_every_file_of_the_tenant(tmp_path: Path) -> None:
    settings = MockWorldSettings(
        lakehouse_max_file_bytes=1024 * 1024, lakehouse_max_volume_bytes=1024 * 1024
    )
    lakehouse = lakehouse_world(tmp_path, start=START, settings=settings)
    blob = b"y" * (700 * 1024)
    assert (
        await put(lakehouse, "/Volumes/knots_prod/bronze/landing/a/2026-11-03/1", blob)
    ).status_code == 204
    full = await put(lakehouse, "/Volumes/knots_test/bronze/landing/a/2026-11-03/2", blob)
    assert full.status_code == 400
    assert full.json()["error_code"] == "RESOURCE_EXHAUSTED"
