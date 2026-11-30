"""The adapter's named requests, as a code-defined connector definition (LG12).

Every call to the workspace goes through one ``RequestBroker`` of the connector instance
(ADR 0018 CG1 to CG5): the broker holds the base URL and the secret reference, renders
these requests with the closed filter set (each path placeholder one percent-encoded
segment, the path below the base path), attaches the OAuth token of
``oauth2_client_credentials`` at the transport and connects only to checked, pinned
addresses. The requests are **code**, never content: shipping is the platform's own data
path, and no person can add or change one.

=================  ======  =====  ===================================================
request            method  effect what
=================  ======  =====  ===================================================
``bronze_put``     PUT     write  ``/api/2.0/fs/files/Volumes/<catalog>/bronze/landing/
                                  <source>/<day>/<file>?overwrite=true`` (Files API)
``silver_put``     PUT     write  ``…/landing/_silver/<table>/<day>/<file>``
``statement``      POST    read   ``/api/2.0/sql/statements`` (Statement Execution API,
                                  a registered ``SELECT`` of :mod:`.statements`)
``statement_get``  GET     read   ``/api/2.0/sql/statements/<id>``
``statement_chunk`` GET    read   ``/api/2.0/sql/statements/<id>/result/chunks/<n>``
=================  ======  =====  ===================================================

``statement`` is a ``POST`` read: its proof is that it only ever carries the registered
``SELECT`` texts of :mod:`.statements` over a principal without ``MODIFY``, so the broker
is told it is proven (``PROVEN``). An upload carries the file's SHA-256 as its idempotency
key, so a retry overwrites the same content-addressed path and is safe (CG6).
"""

from typing import Final

from vibesoar_connector_sdk.http import IDEMPOTENCY_HEADER
from vibesoar_connector_sdk.plan import (
    AuthScheme,
    AuthSpec,
    CompiledDefinition,
    ConnectorPlan,
    Filter,
    IdempotencyCarriage,
    IdempotencyKind,
    LiteralPart,
    Method,
    Placeholder,
    RequestSpec,
    Template,
    TemplatePart,
)
from vibesoar_contracts.connector_content import RequestEffect
from vibesoar_contracts.enums import Capability

CONNECTOR_ID: Final = "layers-databricks"
TOKEN_SLOT: Final = "api-token"  # noqa: S105 - a slot name, not a credential
BRONZE_PUT: Final = "bronze_put"
SILVER_PUT: Final = "silver_put"
STATEMENT: Final = "statement"
STATEMENT_GET: Final = "statement_get"
STATEMENT_CHUNK: Final = "statement_chunk"
PROVEN: Final = frozenset({STATEMENT})
BASE_PATH: Final = ""
TENANT_HEADER: Final = "X-Mock-World-Tenant"
FILES: Final = "/api/2.0/fs/files/Volumes/"
STATEMENTS: Final = "/api/2.0/sql/statements"


def _text(text: str) -> LiteralPart:
    return LiteralPart(text=text)


def _segment(name: str) -> Placeholder:
    return Placeholder(ref=("params", name), filter=Filter.SEGMENT)


def _path(*parts: TemplatePart) -> Template:
    return Template(parts=parts)


def _upload(name: str, path: Template) -> RequestSpec:
    return RequestSpec(
        name=name,
        effect=RequestEffect.WRITE,
        method=Method.PUT,
        path=path,
        query={"overwrite": Template.literal("true")},
        idempotency=IdempotencyCarriage(kind=IdempotencyKind.HEADER, header=IDEMPOTENCY_HEADER),
    )


REQUESTS: Final = (
    _upload(
        BRONZE_PUT,
        _path(
            _text(FILES),
            _segment("catalog"),
            _text("/bronze/landing/"),
            _segment("source"),
            _text("/"),
            _segment("day"),
            _text("/"),
            _segment("file"),
        ),
    ),
    _upload(
        SILVER_PUT,
        _path(
            _text(FILES),
            _segment("catalog"),
            _text("/bronze/landing/_silver/"),
            _segment("table"),
            _text("/"),
            _segment("day"),
            _text("/"),
            _segment("file"),
        ),
    ),
    RequestSpec(
        name=STATEMENT,
        effect=RequestEffect.READ,
        method=Method.POST,
        path=Template.literal(STATEMENTS),
        body=Template(parts=(Placeholder(ref=("params",), filter=Filter.JSON),)),
    ),
    RequestSpec(
        name=STATEMENT_GET,
        effect=RequestEffect.READ,
        method=Method.GET,
        path=_path(_text(f"{STATEMENTS}/"), _segment("statement")),
    ),
    RequestSpec(
        name=STATEMENT_CHUNK,
        effect=RequestEffect.READ,
        method=Method.GET,
        path=_path(
            _text(f"{STATEMENTS}/"),
            _segment("statement"),
            _text("/result/chunks/"),
            _segment("chunk"),
        ),
    ),
)


def definition(*, tenant_header: bool = False) -> CompiledDefinition:
    """The compiled definition the broker enforces. ``tenant_header``: the mock world's
    ``X-Mock-World-Tenant`` from the instance attribute ``tenant`` (demo stacks only). The
    connector plan is structural only: the adapter calls its requests by name, and nothing
    resolves a query kind here (a definition needs a block)."""
    headers = (
        {TENANT_HEADER: Template(parts=(Placeholder(ref=("instance", "tenant")),))}
        if tenant_header
        else {}
    )
    return CompiledDefinition(
        id=CONNECTOR_ID,
        product="Azure Databricks (layer backend)",
        capabilities=(Capability.DETECTION,),
        auth=AuthSpec(scheme=AuthScheme.OAUTH2_CLIENT_CREDENTIALS, slot=TOKEN_SLOT),
        headers=headers,
        requests={r.name: r for r in REQUESTS},
        connector=ConnectorPlan(base_path=BASE_PATH, queries={"lakehouse_statement": STATEMENT}),
    )
