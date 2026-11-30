"""OpenID Connect relying party: authorization code flow with PKCE (S256).

JOSE work (JWKS, signature checks) uses ``joserfc``, the typed JOSE library of the
Authlib project that Authlib itself builds on. Claims are validated with Pydantic and
checked here explicitly, so every rule is visible in one place.
"""

import base64
import hashlib
import hmac
from datetime import datetime
from enum import StrEnum
from urllib.parse import urlencode, urlsplit, urlunsplit

import httpx
from joserfc import jwt
from joserfc.errors import InvalidKeyIdError, JoseError
from joserfc.jwk import KeySet
from pydantic import ValidationError

from vibesoar_api.auth.claims import (
    IdTokenClaims,
    ProviderMetadata,
    TokenErrorResponse,
    TokenResponse,
)
from vibesoar_api.auth.settings import AuthSettings


class OidcError(Exception):
    """A login step failed. ``reason`` is a short code that is safe to log and to return."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason
        self.message = message


class IdpLogout(StrEnum):
    """What became of the IdP session at sign-out (``idpLogout`` on ``auth.logout``)."""

    ENDED = "ended"
    """The IdP confirmed: its SSO session is over, the next sign-in asks for the password."""
    REFUSED = "refused"
    """The IdP answered but refused the request (4xx)."""
    UNAVAILABLE = "unavailable"
    """The IdP could not be asked: unreachable, timed out, a 5xx or no logout endpoint."""
    UNLINKED = "unlinked"
    """The session holds no refresh token from the IdP, so nothing names its SSO session."""


def code_challenge(code_verifier: str) -> str:
    """RFC 7636 S256 challenge."""
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


class OidcClient:
    def __init__(
        self, settings: AuthSettings, *, transport: httpx.AsyncBaseTransport | None = None
    ) -> None:
        self._settings = settings
        self._transport = transport
        self._metadata: ProviderMetadata | None = None
        self._keys: KeySet | None = None

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            transport=self._transport,
            timeout=self._settings.oidc_http_timeout_seconds,
            follow_redirects=False,
        )

    def _back_channel(self, url: str) -> str:
        """``url`` on the internal origin when it is on the issuer's origin and an
        internal URL is set; otherwise unchanged."""
        internal = self._settings.oidc_internal_url
        if internal is None:
            return url
        public = urlsplit(self._settings.oidc_issuer)
        target = urlsplit(url)
        if (target.scheme, target.netloc) != (public.scheme, public.netloc):
            return url
        inner = urlsplit(internal)
        return urlunsplit((inner.scheme, inner.netloc, target.path, target.query, target.fragment))

    async def metadata(self) -> ProviderMetadata:
        if self._metadata is None:
            url = self._back_channel(
                self._settings.oidc_issuer.rstrip("/") + "/.well-known/openid-configuration"
            )
            try:
                async with self._client() as client:
                    response = await client.get(url)
                response.raise_for_status()
                metadata = ProviderMetadata.model_validate_json(response.content)
            except (httpx.HTTPError, ValidationError) as exc:
                raise OidcError("idp_unavailable", "The identity provider is unavailable") from exc
            if metadata.issuer != self._settings.oidc_issuer:
                raise OidcError("idp_misconfigured", "The identity provider issuer does not match")
            self._metadata = metadata.model_copy(
                update={
                    "token_endpoint": self._back_channel(metadata.token_endpoint),
                    "jwks_uri": self._back_channel(metadata.jwks_uri),
                }
            )
        return self._metadata

    async def authorization_url(
        self, *, state: str, nonce: str, code_verifier: str, force_login: bool
    ) -> str:
        """The IdP's authorization URL. ``force_login`` is a step-up: the IdP must
        authenticate the user again, SSO cookie or not."""
        metadata = await self.metadata()
        params = {
            "response_type": "code",
            "client_id": self._settings.oidc_client_id,
            "redirect_uri": self._settings.oidc_redirect_uri,
            "scope": self._settings.oidc_scopes,
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge(code_verifier),
            "code_challenge_method": "S256",
        }
        if force_login:
            params["prompt"] = "login"
            params["max_age"] = "0"
        return f"{metadata.authorization_endpoint}?{urlencode(params)}"

    async def exchange_code(self, code: str, code_verifier: str) -> TokenResponse:
        return await self._token_request(
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": self._settings.oidc_redirect_uri,
                "client_id": self._settings.oidc_client_id,
                "code_verifier": code_verifier,
            },
            failure="token_exchange_failed",
        )

    async def refresh(self, refresh_token: str) -> TokenResponse:
        """Refresh grant over the back channel (LV-040: re-read eligibility).

        ``idp_session_ended`` when the IdP refuses it (the user was disabled, logged out
        or their SSO session ended); ``idp_unavailable`` when it cannot be asked.
        """
        return await self._token_request(
            {
                "grant_type": "refresh_token",
                "refresh_token": refresh_token,
                "client_id": self._settings.oidc_client_id,
                "scope": self._settings.oidc_scopes,
            },
            failure="idp_session_ended",
        )

    async def _post_form(self, url: str, data: dict[str, str]) -> httpx.Response:
        """A back-channel form POST, with client authentication for a confidential client."""
        secret = self._settings.oidc_client_secret
        async with self._client() as client:
            if secret is None:
                return await client.post(url, data=data)
            auth = httpx.BasicAuth(self._settings.oidc_client_id, secret.get_secret_value())
            return await client.post(url, data=data, auth=auth)

    async def _token_request(self, data: dict[str, str], *, failure: str) -> TokenResponse:
        metadata = await self.metadata()
        try:
            response = await self._post_form(metadata.token_endpoint, data)
        except httpx.HTTPError as exc:
            raise OidcError("idp_unavailable", "The identity provider is unavailable") from exc
        if response.status_code >= httpx.codes.INTERNAL_SERVER_ERROR:
            raise OidcError("idp_unavailable", "The identity provider is unavailable")
        if response.status_code != httpx.codes.OK:
            try:
                error = TokenErrorResponse.model_validate_json(response.content).error
            except ValidationError:
                error = f"http_{response.status_code}"
            raise OidcError(failure, f"The token request was rejected ({error})")
        try:
            return TokenResponse.model_validate_json(response.content)
        except ValidationError as exc:
            raise OidcError(failure, "Token response is malformed") from exc

    async def _key_set(self, *, refresh: bool) -> KeySet:
        if self._keys is None or refresh:
            metadata = await self.metadata()
            try:
                async with self._client() as client:
                    response = await client.get(metadata.jwks_uri)
                response.raise_for_status()
                self._keys = KeySet.import_key_set(response.json())
            except (httpx.HTTPError, ValueError, JoseError) as exc:
                raise OidcError("idp_unavailable", "Signing keys are unavailable") from exc
        return self._keys

    async def _decode(self, id_token: str) -> jwt.Token:
        """A token signed with an unknown key id fetches the keys once more: the IdP may
        have rotated its keys since the last fetch."""
        algorithms = self._settings.oidc_algorithms
        try:
            return jwt.decode(id_token, await self._key_set(refresh=False), algorithms=algorithms)
        except InvalidKeyIdError:
            pass

        except (JoseError, ValueError) as exc:
            raise OidcError("invalid_id_token", "ID token signature is invalid") from exc
        try:
            return jwt.decode(id_token, await self._key_set(refresh=True), algorithms=algorithms)
        except (JoseError, ValueError) as exc:
            raise OidcError("invalid_id_token", "ID token signature is invalid") from exc

    async def validate_id_token(self, id_token: str, *, nonce: str, now: datetime) -> IdTokenClaims:
        claims = await self._validated(id_token, now)
        if claims.nonce is None or not hmac.compare_digest(claims.nonce, nonce):
            raise OidcError("invalid_id_token", "ID token nonce does not match")
        return claims

    async def validate_refreshed_id_token(
        self, id_token: str, *, subject: str, now: datetime
    ) -> IdTokenClaims:
        """OIDC Core 12.2: same issuer, subject, audience and authorized party as at the
        sign-in. A refreshed token carries no new nonce; it arrives on the back channel
        straight from the token endpoint, so it cannot be injected by the browser."""
        claims = await self._validated(id_token, now)
        if not hmac.compare_digest(claims.sub, subject):
            raise OidcError("subject_mismatch", "Refreshed ID token names another subject")
        return claims

    async def _validated(self, id_token: str, now: datetime) -> IdTokenClaims:
        token = await self._decode(id_token)
        try:
            claims = IdTokenClaims.model_validate(token.claims)
        except ValidationError as exc:
            raise OidcError("invalid_id_token", "ID token claims are malformed") from exc
        settings = self._settings
        skew = settings.oidc_clock_skew_seconds
        timestamp = int(now.timestamp())
        client_id = settings.oidc_client_id
        if claims.iss != settings.oidc_issuer:
            raise OidcError("invalid_id_token", "ID token issuer does not match")
        if client_id not in claims.audiences:
            raise OidcError("invalid_id_token", "ID token audience does not match")
        if (len(claims.audiences) > 1 or claims.azp is not None) and claims.azp != client_id:
            raise OidcError("invalid_id_token", "ID token authorized party does not match")
        if claims.exp <= timestamp - skew:
            raise OidcError("invalid_id_token", "ID token has expired")
        if claims.iat > timestamp + skew:
            raise OidcError("invalid_id_token", "ID token was issued in the future")
        return claims

    async def end_idp_session(self, refresh_token: str) -> IdpLogout:
        """End the IdP's single sign-on session on the back channel (GAPS G2).

        Keycloak's logout endpoint takes ``client_id`` and the session's ``refresh_token``
        as a form POST (client authentication as for the token endpoint) and answers
        ``204``; the whole SSO session ends, the browser is never involved, so no token
        travels through a URL. Any 2xx counts as ended. A 4xx (token or client refused) is
        ``refused``; no endpoint, a network error or a 5xx is ``unavailable``.
        """
        try:
            metadata = await self.metadata()
        except OidcError:
            return IdpLogout.UNAVAILABLE
        if metadata.end_session_endpoint is None:
            return IdpLogout.UNAVAILABLE
        url = self._back_channel(metadata.end_session_endpoint)
        data = {"client_id": self._settings.oidc_client_id, "refresh_token": refresh_token}
        try:
            response = await self._post_form(url, data)
        except httpx.HTTPError:
            return IdpLogout.UNAVAILABLE
        if response.is_success:
            return IdpLogout.ENDED
        if response.status_code >= httpx.codes.INTERNAL_SERVER_ERROR:
            return IdpLogout.UNAVAILABLE
        return IdpLogout.REFUSED
