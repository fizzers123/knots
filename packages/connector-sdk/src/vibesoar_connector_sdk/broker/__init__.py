"""The broker and the declarative connector (ADR 0018 section 4, CN-012).

A connector definition (content) can ask for nothing but its own named requests; the
broker (code) turns each into one HTTP call for one instance and enforces CG1 to CG7 and
CG12 to CG14 on every call; with a ``Sealer`` it seals every fetched item before anything
is returned (ND3). See ``README.md`` in this folder.
"""

from vibesoar_connector_sdk.broker.auth import (
    ApiKeyHeaderAuth,
    BearerAuth,
    OAuth2ClientCredentials,
    build_auth,
)
from vibesoar_connector_sdk.broker.broker import (
    BrokerSession,
    Collected,
    RequestBroker,
    RunMarks,
    current_run_marks,
    run_marks,
    write_budget,
)
from vibesoar_connector_sdk.broker.channel import BrokerChannel, ChannelAnswer, ChannelCall
from vibesoar_connector_sdk.broker.declarative import (
    DeclarativeConnector,
    ScriptRunner,
    resolve_query_kind,
)
from vibesoar_connector_sdk.broker.egress import (
    ALLOWLIST_ENV,
    DENIED_ENV,
    EgressConfigError,
    EgressPolicy,
)
from vibesoar_connector_sdk.broker.instance import ConnectorInstance, OAuthClient
from vibesoar_connector_sdk.broker.refusals import (
    BrokerRefusal,
    BrokerRefusedError,
    BrokerResponseError,
)
from vibesoar_connector_sdk.broker.render import Inputs, RenderedRequest
from vibesoar_connector_sdk.broker.seal import (
    SealCandidate,
    SealContext,
    SealedEntry,
    SealedRead,
    SealedSet,
    Sealer,
    SealFailedError,
    SealReceipt,
    SealSink,
    SealState,
    TransportReject,
)

__all__ = [
    "ALLOWLIST_ENV",
    "DENIED_ENV",
    "ApiKeyHeaderAuth",
    "BearerAuth",
    "BrokerChannel",
    "BrokerRefusal",
    "BrokerRefusedError",
    "BrokerResponseError",
    "BrokerSession",
    "ChannelAnswer",
    "ChannelCall",
    "Collected",
    "ConnectorInstance",
    "DeclarativeConnector",
    "EgressConfigError",
    "EgressPolicy",
    "Inputs",
    "OAuth2ClientCredentials",
    "OAuthClient",
    "RenderedRequest",
    "RequestBroker",
    "RunMarks",
    "ScriptRunner",
    "SealCandidate",
    "SealContext",
    "SealFailedError",
    "SealReceipt",
    "SealSink",
    "SealState",
    "SealedEntry",
    "SealedRead",
    "SealedSet",
    "Sealer",
    "TransportReject",
    "build_auth",
    "current_run_marks",
    "resolve_query_kind",
    "run_marks",
    "write_budget",
]
