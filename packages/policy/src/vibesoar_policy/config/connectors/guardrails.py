"""The guardrails of the ``connectors`` domain, CON1 to CON4, one function each (code).

Each returns the refusals it finds, with a schema path, a reason code and its guardrail;
never the value that broke it. :func:`check_compiled` runs all of them; the compiler, the
loader (``load_compiled``) and the sync call it, so no process ever uses a value that
breaks one (G16).

- **CON1 references only, never values** (CG1, NFR-08): every slot maps to a reference in
  the grammar every secrets provider names (``secret_reference_invalid``) that names its
  own connector and no other connector, code connector or KNOTS namespace
  (``secret_reference_not_own``, FT-090: an instance never borrows the PAM token); a
  reference, an
  attribute value or a client id that looks like a credential, or an attribute named like
  one, is refused (``secret_value_in_content``), whether or not it is one;
- **CON2 egress only to a named endpoint, over TLS** (CG2, NFR-09): a literal base or token
  URL is ``https`` (``endpoint_not_https``) with a host name, an optional port and a plain
  path: no credentials, query, fragment or escape (``endpoint_invalid``); a token route
  below a deployment endpoint is a plain path. The deployment's egress allowlist
  (``VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST``) and the address checks of the transport apply
  on top, in every process, at load;
- **CON3 the tier-0 products and the staff portal stay code** (K3, CG19):
  ``cyberark``, ``entra-pim`` and ``portal`` have no instance (``code_connector_instance``);
- **CON4 step providers**: every capability names its ``detect``, ``investigate`` and
  ``act`` provider (``step_provider_missing``), and a connector named as a provider has an
  enabled instance in the same version (``step_provider_without_instance``). A combined
  provider ``builtin+<connector>`` (FT-022) stands only on a step of ``COMBINABLE_STEPS``
  (UEBA's ``detect``; elsewhere ``step_provider_not_combinable``), and its connector has an
  enabled instance as well.

"A new instance or a new base URL needs the owner approval" is not a guardrail of one
value but of a change: the impact report marks it ``wider`` and the promotion gate then
needs the owner approval (``vibesoar_policy.config.connectors.impact``). A reference the
secrets provider cannot resolve is not a guardrail either: references are resolved on
every call, never at load, so an unreachable vault degrades the connectors whose
reference it holds and nothing else (NFR-12).
"""

from collections.abc import Callable

from vibesoar_contracts.enums import Capability, Step
from vibesoar_policy.config.connectors.compiled import CompiledConnectors
from vibesoar_policy.config.connectors.vocabulary import (
    BUILTIN,
    COMBINABLE_STEPS,
    MAX_REFERENCE_LENGTH,
    REFERENCE,
    RESERVED_ATTRIBUTES,
    TOKEN_PATH,
    URL,
    credential_name,
    foreign_reference,
    is_code_connector,
    is_combined,
    looks_like_a_value,
    provider_connectors,
)
from vibesoar_policy.config.refusals import DomainGuardrail, Refusal, RefusalReason

R = RefusalReason
G = DomainGuardrail
STEPS = (Step.DETECT, Step.INVESTIGATE, Step.ACT)


def _path(connector_id: str, *parts: str) -> str:
    """``instances.<id>...``: the document's own key is not repeated (``path_of``)."""
    return ".".join(("instances", connector_id, *parts))


def references_only(compiled: CompiledConnectors) -> list[Refusal]:
    """CON1."""
    found: list[Refusal] = []
    ids = frozenset(compiled.instances)
    for cid, instance in compiled.instances.items():
        for slot, reference in instance.secret_refs.items():
            path = _path(cid, "secrets", slot)
            if looks_like_a_value(reference):
                found.append(Refusal(path, R.SECRET_VALUE_IN_CONTENT, domain_guardrail=G.CON1))
            elif len(reference) > MAX_REFERENCE_LENGTH or not REFERENCE.fullmatch(reference):
                found.append(Refusal(path, R.SECRET_REFERENCE_INVALID, domain_guardrail=G.CON1))
            elif foreign_reference(cid, reference, ids):
                found.append(Refusal(path, R.SECRET_REFERENCE_NOT_OWN, domain_guardrail=G.CON1))
        for name, value in instance.attributes.items():
            if credential_name(name) or looks_like_a_value(value):
                found.append(
                    Refusal(
                        _path(cid, "attributes", name),
                        R.SECRET_VALUE_IN_CONTENT,
                        domain_guardrail=G.CON1,
                    )
                )
            if name in RESERVED_ATTRIBUTES:
                found.append(
                    Refusal(
                        _path(cid, "attributes", name), R.FIXED_IN_CODE, domain_guardrail=G.CON1
                    )
                )
        if instance.oauth is not None and looks_like_a_value(instance.oauth.client_id):
            found.append(
                Refusal(
                    _path(cid, "oauth", "clientId"),
                    R.SECRET_VALUE_IN_CONTENT,
                    domain_guardrail=G.CON1,
                )
            )
    return found


def url_refusal(url: str) -> RefusalReason | None:
    """Why a literal URL is refused (CON2), or ``None``."""
    if not url.lower().startswith("https://"):
        return R.ENDPOINT_NOT_HTTPS
    match = URL.fullmatch(url)
    if match is None or ".." in url:
        return R.ENDPOINT_INVALID
    port = match.group("port")
    if port is not None and not 0 < int(port) < 65536:
        return R.ENDPOINT_INVALID
    return None


def tls_endpoints(compiled: CompiledConnectors) -> list[Refusal]:
    """CON2."""
    found: list[Refusal] = []
    for cid, instance in compiled.instances.items():
        if instance.endpoint.url is not None:
            reason = url_refusal(instance.endpoint.url)
            if reason is not None:
                found.append(
                    Refusal(_path(cid, "endpoint", "url"), reason, domain_guardrail=G.CON2)
                )
        oauth = instance.oauth
        if oauth is None:
            continue
        if oauth.token_url is not None:
            reason = url_refusal(oauth.token_url)
            if reason is not None:
                found.append(
                    Refusal(_path(cid, "oauth", "tokenUrl"), reason, domain_guardrail=G.CON2)
                )
        if oauth.token_path is not None and (
            not TOKEN_PATH.fullmatch(oauth.token_path) or ".." in oauth.token_path
        ):
            found.append(
                Refusal(
                    _path(cid, "oauth", "tokenPath"), R.ENDPOINT_INVALID, domain_guardrail=G.CON2
                )
            )
    return found


def code_connectors_stay_code(compiled: CompiledConnectors) -> list[Refusal]:
    """CON3."""
    return [
        Refusal(_path(cid), R.CODE_CONNECTOR_INSTANCE, domain_guardrail=G.CON3)
        for cid in compiled.instances
        if is_code_connector(cid)
    ]


def step_providers(compiled: CompiledConnectors) -> list[Refusal]:
    """CON4."""
    found: list[Refusal] = []
    for capability in Capability:
        steps = compiled.providers.get(capability, {})
        for step in STEPS:
            path = f"providers.capabilities.{capability.value}.{step.value}"
            provider = steps.get(step)
            if provider is None:
                found.append(Refusal(path, R.STEP_PROVIDER_MISSING, domain_guardrail=G.CON4))
                continue
            if provider == BUILTIN:
                continue
            if is_combined(provider) and (capability, step) not in COMBINABLE_STEPS:
                found.append(Refusal(path, R.STEP_PROVIDER_NOT_COMBINABLE, domain_guardrail=G.CON4))
                continue
            for connector_id in provider_connectors(provider):
                instance = compiled.instance(connector_id)
                if instance is None or not instance.enabled:
                    found.append(
                        Refusal(path, R.STEP_PROVIDER_WITHOUT_INSTANCE, domain_guardrail=G.CON4)
                    )
    return found


GUARDRAILS: tuple[Callable[[CompiledConnectors], list[Refusal]], ...] = (
    references_only,
    tls_endpoints,
    code_connectors_stay_code,
    step_providers,
)


def check_compiled(compiled: CompiledConnectors) -> list[Refusal]:
    """Every refusal of CON1 to CON4, in path order."""
    found = [r for check in GUARDRAILS for r in check(compiled)]
    return sorted(found, key=lambda r: (r.path, r.reason.value))
