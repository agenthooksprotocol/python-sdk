"""MCP-aligned OAuth 2.1 client and server primitives (RFC 9728 / RFC 8414 / RFC 7591 / RFC 8707).

Requires ``agenthooksprotocol[oauth]`` (``httpx>=0.28,<1``).
"""

from __future__ import annotations

import base64
from collections.abc import AsyncGenerator, Awaitable, Callable, Generator, Mapping
from dataclasses import dataclass, field
import hashlib
import re
import secrets
import time
from typing import Any, Literal, Protocol, runtime_checkable
from urllib.parse import urlencode, urlsplit, urlunsplit

import anyio
import httpx

from .server.auth import (
    AccessToken as AccessToken,
    BearerAuthMiddleware as BearerAuthMiddleware,
    ProtectedResourceMetadata as ProtectedResourceMetadata,
    TokenVerifier as TokenVerifier,
    format_www_authenticate as format_www_authenticate,
    protected_resource_metadata_app as protected_resource_metadata_app,
)


class OAuthFlowError(Exception):
    """Raised when an OAuth 2.1 discovery, registration, or token exchange fails."""


class OAuthTokenError(OAuthFlowError):
    """Raised when a token endpoint returns an error or invalid token payload."""


class OAuthRegistrationError(OAuthFlowError):
    """Raised when dynamic client registration fails."""


@dataclass
class OAuthToken:
    """OAuth 2.0 token response payload (structural match to MCP OAuthToken)."""

    access_token: str = field(repr=False)
    token_type: str = "Bearer"
    expires_in: int | None = None
    scope: str | None = None
    refresh_token: str | None = field(default=None, repr=False)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "access_token": self.access_token,
            "token_type": self.token_type,
        }
        if self.expires_in is not None:
            payload["expires_in"] = self.expires_in
        if self.scope is not None:
            payload["scope"] = self.scope
        if self.refresh_token is not None:
            payload["refresh_token"] = self.refresh_token
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> OAuthToken:
        access_token = data.get("access_token")
        if not isinstance(access_token, str) or not access_token:
            raise OAuthTokenError("Token response missing non-empty 'access_token'")
        token_type = data.get("token_type", "Bearer")
        if not isinstance(token_type, str) or not token_type:
            token_type = "Bearer"
        raw_expires = data.get("expires_in")
        expires_in: int | None = None
        if isinstance(raw_expires, int) and not isinstance(raw_expires, bool):
            expires_in = raw_expires
        elif isinstance(raw_expires, float):
            expires_in = int(raw_expires)
        raw_scope = data.get("scope")
        scope = raw_scope if isinstance(raw_scope, str) else None
        raw_refresh = data.get("refresh_token")
        refresh_token = raw_refresh if isinstance(raw_refresh, str) and raw_refresh else None
        return cls(
            access_token=access_token,
            token_type=token_type,
            expires_in=expires_in,
            scope=scope,
            refresh_token=refresh_token,
        )


@dataclass
class OAuthClientMetadata:
    """RFC 7591 OAuth 2.0 client metadata (structural match to MCP OAuthClientMetadata)."""

    redirect_uris: list[str] = field(default_factory=list)
    token_endpoint_auth_method: str = "none"
    grant_types: list[str] = field(
        default_factory=lambda: ["authorization_code", "refresh_token"]
    )
    response_types: list[str] = field(default_factory=lambda: ["code"])
    scope: str | None = None
    client_name: str | None = None
    client_uri: str | None = None
    logo_uri: str | None = None
    contacts: list[str] | None = None
    tos_uri: str | None = None
    policy_uri: str | None = None
    jwks_uri: str | None = None
    jwks: dict[str, Any] | None = None
    software_id: str | None = None
    software_version: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "redirect_uris": list(self.redirect_uris),
            "token_endpoint_auth_method": self.token_endpoint_auth_method,
            "grant_types": list(self.grant_types),
            "response_types": list(self.response_types),
        }
        optional_fields = (
            "scope",
            "client_name",
            "client_uri",
            "logo_uri",
            "contacts",
            "tos_uri",
            "policy_uri",
            "jwks_uri",
            "jwks",
            "software_id",
            "software_version",
        )
        for name in optional_fields:
            value = getattr(self, name)
            if value is not None:
                payload[name] = list(value) if isinstance(value, list) else value
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> OAuthClientMetadata:
        def _str_list(key: str, default: list[str]) -> list[str]:
            val = data.get(key)
            if isinstance(val, list) and all(isinstance(x, str) for x in val):
                return list(val)
            return list(default)

        def _opt_str(key: str) -> str | None:
            val = data.get(key)
            return val if isinstance(val, str) else None

        def _opt_str_list(key: str) -> list[str] | None:
            val = data.get(key)
            if isinstance(val, list) and all(isinstance(x, str) for x in val):
                return list(val)
            return None

        raw_jwks = data.get("jwks")
        jwks = dict(raw_jwks) if isinstance(raw_jwks, Mapping) else None
        raw_auth_method = data.get("token_endpoint_auth_method")
        auth_method = (
            raw_auth_method
            if isinstance(raw_auth_method, str) and raw_auth_method
            else "none"
        )
        return cls(
            redirect_uris=_str_list("redirect_uris", []),
            token_endpoint_auth_method=auth_method,
            grant_types=_str_list(
                "grant_types", ["authorization_code", "refresh_token"]
            ),
            response_types=_str_list("response_types", ["code"]),
            scope=_opt_str("scope"),
            client_name=_opt_str("client_name"),
            client_uri=_opt_str("client_uri"),
            logo_uri=_opt_str("logo_uri"),
            contacts=_opt_str_list("contacts"),
            tos_uri=_opt_str("tos_uri"),
            policy_uri=_opt_str("policy_uri"),
            jwks_uri=_opt_str("jwks_uri"),
            jwks=jwks,
            software_id=_opt_str("software_id"),
            software_version=_opt_str("software_version"),
        )


@dataclass
class OAuthClientInformationFull:
    """RFC 7591 registered client information (structural match to MCP OAuthClientInformationFull)."""

    client_id: str
    client_secret: str | None = field(default=None, repr=False)
    client_id_issued_at: int | None = None
    client_secret_expires_at: int | None = None
    redirect_uris: list[str] = field(default_factory=list)
    token_endpoint_auth_method: str = "none"
    grant_types: list[str] = field(
        default_factory=lambda: ["authorization_code", "refresh_token"]
    )
    response_types: list[str] = field(default_factory=lambda: ["code"])
    scope: str | None = None
    client_name: str | None = None
    client_uri: str | None = None
    logo_uri: str | None = None
    contacts: list[str] | None = None
    tos_uri: str | None = None
    policy_uri: str | None = None
    jwks_uri: str | None = None
    jwks: dict[str, Any] | None = None
    software_id: str | None = None
    software_version: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "client_id": self.client_id,
            "redirect_uris": list(self.redirect_uris),
            "token_endpoint_auth_method": self.token_endpoint_auth_method,
            "grant_types": list(self.grant_types),
            "response_types": list(self.response_types),
        }
        optional_fields = (
            "client_secret",
            "client_id_issued_at",
            "client_secret_expires_at",
            "scope",
            "client_name",
            "client_uri",
            "logo_uri",
            "contacts",
            "tos_uri",
            "policy_uri",
            "jwks_uri",
            "jwks",
            "software_id",
            "software_version",
        )
        for name in optional_fields:
            value = getattr(self, name)
            if value is not None:
                payload[name] = list(value) if isinstance(value, list) else value
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> OAuthClientInformationFull:
        client_id = data.get("client_id")
        if not isinstance(client_id, str) or not client_id:
            raise OAuthRegistrationError("Client information missing 'client_id'")
        meta = OAuthClientMetadata.from_dict(data)
        raw_secret = data.get("client_secret")
        client_secret = raw_secret if isinstance(raw_secret, str) else None
        raw_issued = data.get("client_id_issued_at")
        issued_at = (
            raw_issued
            if isinstance(raw_issued, int) and not isinstance(raw_issued, bool)
            else None
        )
        raw_expires = data.get("client_secret_expires_at")
        expires_at = (
            raw_expires
            if isinstance(raw_expires, int) and not isinstance(raw_expires, bool)
            else None
        )
        return cls(
            client_id=client_id,
            client_secret=client_secret,
            client_id_issued_at=issued_at,
            client_secret_expires_at=expires_at,
            redirect_uris=meta.redirect_uris,
            token_endpoint_auth_method=meta.token_endpoint_auth_method,
            grant_types=meta.grant_types,
            response_types=meta.response_types,
            scope=meta.scope,
            client_name=meta.client_name,
            client_uri=meta.client_uri,
            logo_uri=meta.logo_uri,
            contacts=meta.contacts,
            tos_uri=meta.tos_uri,
            policy_uri=meta.policy_uri,
            jwks_uri=meta.jwks_uri,
            jwks=meta.jwks,
            software_id=meta.software_id,
            software_version=meta.software_version,
        )


@dataclass
class OAuthMetadata:
    """RFC 8414 / OIDC Authorization Server Metadata (structural match to MCP OAuthMetadata)."""

    issuer: str
    authorization_endpoint: str | None = None
    token_endpoint: str | None = None
    registration_endpoint: str | None = None
    scopes_supported: list[str] | None = None
    response_types_supported: list[str] = field(default_factory=lambda: ["code"])
    grant_types_supported: list[str] | None = None
    token_endpoint_auth_methods_supported: list[str] | None = None
    code_challenge_methods_supported: list[str] | None = None
    client_id_metadata_document_supported: bool | None = None
    revocation_endpoint: str | None = None
    introspection_endpoint: str | None = None
    jwks_uri: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "issuer": self.issuer,
            "response_types_supported": list(self.response_types_supported),
        }
        optional_fields = (
            "authorization_endpoint",
            "token_endpoint",
            "registration_endpoint",
            "scopes_supported",
            "grant_types_supported",
            "token_endpoint_auth_methods_supported",
            "code_challenge_methods_supported",
            "client_id_metadata_document_supported",
            "revocation_endpoint",
            "introspection_endpoint",
            "jwks_uri",
        )
        for name in optional_fields:
            value = getattr(self, name)
            if value is not None:
                payload[name] = list(value) if isinstance(value, list) else value
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> OAuthMetadata:
        issuer = data.get("issuer")
        if not isinstance(issuer, str) or not issuer:
            raise OAuthFlowError("Authorization server metadata missing 'issuer'")

        def _opt_str(key: str) -> str | None:
            val = data.get(key)
            return val if isinstance(val, str) and val else None

        def _opt_str_list(key: str) -> list[str] | None:
            val = data.get(key)
            if isinstance(val, list) and all(isinstance(x, str) for x in val):
                return list(val)
            return None

        def _opt_bool(key: str) -> bool | None:
            val = data.get(key)
            return val if isinstance(val, bool) else None

        raw_response_types = _opt_str_list("response_types_supported")
        return cls(
            issuer=issuer,
            authorization_endpoint=_opt_str("authorization_endpoint"),
            token_endpoint=_opt_str("token_endpoint"),
            registration_endpoint=_opt_str("registration_endpoint"),
            scopes_supported=_opt_str_list("scopes_supported"),
            response_types_supported=(
                raw_response_types if raw_response_types is not None else ["code"]
            ),
            grant_types_supported=_opt_str_list("grant_types_supported"),
            token_endpoint_auth_methods_supported=_opt_str_list(
                "token_endpoint_auth_methods_supported"
            ),
            code_challenge_methods_supported=_opt_str_list(
                "code_challenge_methods_supported"
            ),
            client_id_metadata_document_supported=_opt_bool(
                "client_id_metadata_document_supported"
            ),
            revocation_endpoint=_opt_str("revocation_endpoint"),
            introspection_endpoint=_opt_str("introspection_endpoint"),
            jwks_uri=_opt_str("jwks_uri"),
        )


@dataclass(frozen=True)
class AuthorizationCodeResult:
    """Result returned by an OAuth authorization callback handler."""

    code: str = field(repr=False)
    state: str | None = None
    iss: str | None = None


@runtime_checkable
class TokenStorage(Protocol):
    """Persistent or in-memory OAuth token & client info storage (structural match to MCP TokenStorage)."""

    async def get_tokens(self) -> OAuthToken | None: ...

    async def set_tokens(self, tokens: OAuthToken) -> None: ...

    async def get_client_info(self) -> OAuthClientInformationFull | None: ...

    async def set_client_info(
        self, client_info: OAuthClientInformationFull
    ) -> None: ...


class InMemoryTokenStorage:
    """Default in-memory TokenStorage implementation."""

    def __init__(
        self,
        *,
        tokens: OAuthToken | None = None,
        client_info: OAuthClientInformationFull | None = None,
    ) -> None:
        self._tokens: OAuthToken | None = tokens
        self._client_info: OAuthClientInformationFull | None = client_info

    async def get_tokens(self) -> OAuthToken | None:
        return self._tokens

    async def set_tokens(self, tokens: OAuthToken) -> None:
        self._tokens = tokens

    async def get_client_info(self) -> OAuthClientInformationFull | None:
        return self._client_info

    async def set_client_info(
        self, client_info: OAuthClientInformationFull
    ) -> None:
        self._client_info = client_info


# ---------------------------------------------------------------------------
# WWW-Authenticate parsing (RFC 6750 / RFC 9728)
# ---------------------------------------------------------------------------

_BEARER_PARAM_RE = re.compile(
    r'([A-Za-z0-9_\-]+)\s*=\s*(?:"((?:\\.|[^"\\])*)"|([^\s,]+))'
)


def parse_www_authenticate(header_value: str) -> dict[str, str]:
    """Extract Bearer challenge parameters from a WWW-Authenticate header."""
    if not header_value:
        return {}
    match = re.search(r"(?:^|,)\s*Bearer(?:\s+|$)", header_value, re.IGNORECASE)
    if match is None:
        return {}
    remainder = header_value[match.end() :]
    params: dict[str, str] = {}
    pos = 0
    while pos < len(remainder):
        while pos < len(remainder) and remainder[pos] in " \t,":
            pos += 1
        if pos >= len(remainder):
            break
        m = _BEARER_PARAM_RE.match(remainder, pos)
        if m is None:
            # Start of another auth scheme (e.g. Basic realm="...")
            break
        key = m.group(1).lower()
        if m.group(2) is not None:
            value = re.sub(r"\\(.)", r"\1", m.group(2))
        else:
            value = m.group(3)
        params[key] = value
        pos = m.end()
    return params


def is_insufficient_scope(headers: Mapping[str, str]) -> bool:
    """Return True if headers contain a Bearer insufficient_scope challenge."""
    www_auth = ""
    for key, value in headers.items():
        if key.lower() == "www-authenticate":
            www_auth = value
            break
    if not www_auth:
        return False
    return parse_www_authenticate(www_auth).get("error") == "insufficient_scope"


# ---------------------------------------------------------------------------
# Discovery, PKCE S256, and URL helpers (MCP 2025-11-25)
# ---------------------------------------------------------------------------


def _canonical_resource_url(url: str) -> str:
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    return urlunsplit((scheme, netloc, parsed.path, parsed.query, ""))


def _validate_redirect_uri(uri: str) -> str:
    parsed = urlsplit(uri)
    scheme = parsed.scheme.lower()
    if scheme == "https":
        if not parsed.hostname:
            raise OAuthFlowError(f"Invalid redirect_uri: {uri!r}")
        return uri
    if scheme == "http" and parsed.hostname in ("127.0.0.1", "::1", "localhost"):
        return uri
    raise OAuthFlowError(
        f"redirect_uri must use https or loopback http (127.0.0.1, [::1], localhost): {uri!r}"
    )


def _generate_pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def _prm_discovery_urls(server_url: str) -> list[str]:
    parsed = urlsplit(server_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    path = parsed.path.rstrip("/")
    urls: list[str] = []
    if path:
        urls.append(f"{origin}/.well-known/oauth-protected-resource{path}")
    urls.append(f"{origin}/.well-known/oauth-protected-resource")
    return urls


def _as_metadata_discovery_urls(issuer_url: str) -> list[str]:
    parsed = urlsplit(issuer_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    path = parsed.path.rstrip("/")
    if path:
        return [
            f"{origin}/.well-known/oauth-authorization-server{path}",
            f"{origin}/.well-known/openid-configuration{path}",
            f"{origin}{path}/.well-known/openid-configuration",
        ]
    return [
        f"{origin}/.well-known/oauth-authorization-server",
        f"{origin}/.well-known/openid-configuration",
    ]


def _validate_prm_resource(server_url: str, prm_resource: str) -> bool:
    server = urlsplit(_canonical_resource_url(server_url))
    resource = urlsplit(_canonical_resource_url(prm_resource))
    if server.scheme != resource.scheme or server.netloc != resource.netloc:
        return False
    res_path = resource.path.rstrip("/")
    srv_path = server.path.rstrip("/")
    if not res_path:
        return True
    return srv_path == res_path or srv_path.startswith(res_path + "/")


def _apply_client_auth(
    form: dict[str, str],
    headers: dict[str, str],
    client_id: str,
    client_secret: str | None,
    auth_method: str,
) -> None:
    if client_secret and auth_method == "client_secret_basic":
        raw = f"{client_id}:{client_secret}".encode("utf-8")
        headers["Authorization"] = "Basic " + base64.b64encode(raw).decode("ascii")
    else:
        form["client_id"] = client_id
        if client_secret and auth_method == "client_secret_post":
            form["client_secret"] = client_secret


def _build_token_request(
    token_endpoint: str,
    form: dict[str, str],
    *,
    client_id: str,
    client_secret: str | None,
    auth_method: str,
) -> httpx.Request:
    headers: dict[str, str] = {
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json",
    }
    body = dict(form)
    _apply_client_auth(body, headers, client_id, client_secret, auth_method)
    return httpx.Request(
        "POST",
        token_endpoint,
        content=urlencode(body).encode("utf-8"),
        headers=headers,
    )


def _parse_token_response(
    response: httpx.Response, *, fallback_refresh_token: str | None = None
) -> OAuthToken:
    if response.status_code != 200:
        raise OAuthTokenError(
            f"Token endpoint returned HTTP {response.status_code}"
        )
    try:
        data = response.json()
    except ValueError as exc:
        raise OAuthTokenError("Token endpoint returned non-JSON payload") from exc
    if not isinstance(data, Mapping):
        raise OAuthTokenError("Token endpoint returned invalid JSON object")
    token = OAuthToken.from_dict(data)
    if token.refresh_token is None and fallback_refresh_token is not None:
        token.refresh_token = fallback_refresh_token
    return token


# ---------------------------------------------------------------------------
# httpx.Auth Implementations
# ---------------------------------------------------------------------------


class BearerAuth(httpx.Auth):
    """Static Bearer token httpx.Auth."""

    def __init__(self, token: str) -> None:
        if not isinstance(token, str) or not token:
            raise ValueError("Bearer token must be a non-empty string")
        self._token = token

    def auth_flow(
        self, request: httpx.Request
    ) -> Generator[httpx.Request, httpx.Response, None]:
        request.headers["Authorization"] = f"Bearer {self._token}"
        yield request


class OAuthClientProvider(httpx.Auth):
    """MCP-aligned OAuth 2.1 httpx.Auth provider (structural match to mcp.client.auth.OAuthClientProvider).

    Performs RFC 9728 Protected Resource Metadata discovery, RFC 8414 / OIDC
    Authorization Server discovery, pre-registered / CIMD / RFC 7591 DCR client
    selection, PKCE S256 authorization code exchange with RFC 8707 resource
    indicators, refresh token renewal, and 403 insufficient_scope step-up.
    """

    requires_response_body = True

    def __init__(
        self,
        server_url: str,
        client_metadata: OAuthClientMetadata,
        storage: TokenStorage,
        redirect_handler: Callable[[str], Awaitable[None]] | None = None,
        callback_handler: (
            Callable[[], Awaitable[AuthorizationCodeResult | tuple[str, str | None]]]
            | None
        ) = None,
        timeout: float = 300.0,
        client_metadata_url: str | None = None,
    ) -> None:
        self.server_url = server_url
        self.client_metadata = client_metadata
        self.storage = storage
        self.redirect_handler = redirect_handler
        self.callback_handler = callback_handler
        self.timeout = timeout
        self.client_metadata_url = client_metadata_url

        self._lock = anyio.Lock()
        self._prm: ProtectedResourceMetadata | None = None
        self._as_metadata: OAuthMetadata | None = None
        self._resource: str = _canonical_resource_url(server_url)
        self._token_expiry_time: float | None = None

    def _record_expiry(self, tokens: OAuthToken) -> None:
        if tokens.expires_in is not None:
            self._token_expiry_time = time.time() + tokens.expires_in
        else:
            self._token_expiry_time = None

    def _is_token_expired(self) -> bool:
        if self._token_expiry_time is None:
            return False
        # Refresh 10 seconds before nominal expiry.
        return time.time() >= (self._token_expiry_time - 10.0)

    async def _discover_prm(
        self, resource_metadata_url: str | None
    ) -> AsyncGenerator[httpx.Request, httpx.Response]:
        candidates: list[str] = []
        if resource_metadata_url:
            candidates.append(resource_metadata_url)
        for url in _prm_discovery_urls(self.server_url):
            if url not in candidates:
                candidates.append(url)

        for url in candidates:
            req = httpx.Request("GET", url, headers={"Accept": "application/json"})
            resp = yield req
            await resp.aread()
            if resp.status_code == 200:
                try:
                    data = resp.json()
                except ValueError:
                    continue
                if isinstance(data, Mapping):
                    prm = ProtectedResourceMetadata.from_dict(data)
                    if not _validate_prm_resource(self.server_url, prm.resource):
                        raise OAuthFlowError(
                            f"PRM resource {prm.resource!r} does not match server_url {self.server_url!r}"
                        )
                    self._prm = prm
                    self._resource = _canonical_resource_url(prm.resource)
                    return

    async def _discover_as_metadata(
        self,
    ) -> AsyncGenerator[httpx.Request, httpx.Response]:
        if self._prm is not None and self._prm.authorization_servers:
            issuer_url = self._prm.authorization_servers[0]
        else:
            parsed = urlsplit(self.server_url)
            issuer_url = f"{parsed.scheme}://{parsed.netloc}"

        for url in _as_metadata_discovery_urls(issuer_url):
            req = httpx.Request("GET", url, headers={"Accept": "application/json"})
            resp = yield req
            await resp.aread()
            if resp.status_code == 200:
                try:
                    data = resp.json()
                except ValueError:
                    continue
                if isinstance(data, Mapping):
                    metadata = OAuthMetadata.from_dict(data)
                    if (
                        metadata.code_challenge_methods_supported is not None
                        and "S256" not in metadata.code_challenge_methods_supported
                    ):
                        raise OAuthFlowError(
                            "Authorization server does not support PKCE S256"
                        )
                    self._as_metadata = metadata
                    return

        raise OAuthFlowError(
            f"Failed to discover OAuth Authorization Server metadata for {issuer_url!r}"
        )

    async def _ensure_client_info(
        self,
    ) -> AsyncGenerator[httpx.Request, httpx.Response]:
        existing = await self.storage.get_client_info()
        if existing is not None:
            return

        as_meta = self._as_metadata
        if as_meta is None:
            raise OAuthFlowError("Authorization server metadata not discovered")

        # 1. Client ID Metadata Document (CIMD) per MCP 2025-11-25
        if (
            self.client_metadata_url
            and as_meta.client_id_metadata_document_supported is True
        ):
            parsed = urlsplit(self.client_metadata_url)
            if parsed.scheme.lower() != "https" or not parsed.path or parsed.path == "/":
                raise OAuthRegistrationError(
                    "client_metadata_url must be an HTTPS URL with a non-root path"
                )
            info = OAuthClientInformationFull(
                client_id=self.client_metadata_url,
                redirect_uris=list(self.client_metadata.redirect_uris),
                token_endpoint_auth_method=self.client_metadata.token_endpoint_auth_method,
                grant_types=list(self.client_metadata.grant_types),
                response_types=list(self.client_metadata.response_types),
                scope=self.client_metadata.scope,
                client_name=self.client_metadata.client_name,
            )
            await self.storage.set_client_info(info)
            return

        # 2. Dynamic Client Registration (RFC 7591)
        if as_meta.registration_endpoint:
            reg_req = httpx.Request(
                "POST",
                as_meta.registration_endpoint,
                json=self.client_metadata.to_dict(),
                headers={"Accept": "application/json"},
            )
            reg_resp = yield reg_req
            await reg_resp.aread()
            if reg_resp.status_code not in (200, 201):
                raise OAuthRegistrationError(
                    f"Dynamic client registration failed with HTTP {reg_resp.status_code}"
                )
            try:
                data = reg_resp.json()
            except ValueError as exc:
                raise OAuthRegistrationError(
                    "Dynamic client registration returned non-JSON payload"
                ) from exc
            if not isinstance(data, Mapping):
                raise OAuthRegistrationError(
                    "Dynamic client registration returned invalid JSON object"
                )
            info = OAuthClientInformationFull.from_dict(data)
            await self.storage.set_client_info(info)
            return

        raise OAuthRegistrationError(
            "No pre-registered client_id, CIMD not supported, and no registration_endpoint available"
        )

    async def _ensure_discovered(
        self, resource_metadata_url: str | None = None
    ) -> AsyncGenerator[httpx.Request, httpx.Response]:
        if self._as_metadata is None:
            gen_prm = self._discover_prm(resource_metadata_url)
            try:
                req = await gen_prm.asend(None)  # type: ignore[arg-type]
                while True:
                    resp = yield req
                    req = await gen_prm.asend(resp)
            except StopAsyncIteration:
                pass

            gen_as = self._discover_as_metadata()
            try:
                req = await gen_as.asend(None)  # type: ignore[arg-type]
                while True:
                    resp = yield req
                    req = await gen_as.asend(resp)
            except StopAsyncIteration:
                pass

        gen_client = self._ensure_client_info()
        try:
            req = await gen_client.asend(None)  # type: ignore[arg-type]
            while True:
                resp = yield req
                req = await gen_client.asend(resp)
        except StopAsyncIteration:
            pass

    async def _try_refresh(
        self, refresh_token: str, *, scope: str | None = None
    ) -> AsyncGenerator[httpx.Request, httpx.Response]:
        as_meta = self._as_metadata
        client_info = await self.storage.get_client_info()
        if as_meta is None or not as_meta.token_endpoint or client_info is None:
            return
        form: dict[str, str] = {
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "resource": self._resource,
        }
        if scope:
            form["scope"] = scope
        token_req = _build_token_request(
            as_meta.token_endpoint,
            form,
            client_id=client_info.client_id,
            client_secret=client_info.client_secret,
            auth_method=client_info.token_endpoint_auth_method,
        )
        token_resp = yield token_req
        await token_resp.aread()
        if token_resp.status_code == 200:
            try:
                new_tokens = _parse_token_response(
                    token_resp, fallback_refresh_token=refresh_token
                )
            except OAuthTokenError:
                return
            await self.storage.set_tokens(new_tokens)
            self._record_expiry(new_tokens)

    async def _authorize_pkce(
        self, *, scope: str | None = None
    ) -> AsyncGenerator[httpx.Request, httpx.Response]:
        if self.redirect_handler is None or self.callback_handler is None:
            raise OAuthFlowError(
                "Authorization code flow requires redirect_handler and callback_handler"
            )
        as_meta = self._as_metadata
        client_info = await self.storage.get_client_info()
        if (
            as_meta is None
            or not as_meta.authorization_endpoint
            or not as_meta.token_endpoint
            or client_info is None
        ):
            raise OAuthFlowError(
                "Authorization server metadata or client registration incomplete"
            )

        redirect_uris = client_info.redirect_uris or self.client_metadata.redirect_uris
        if not redirect_uris:
            raise OAuthFlowError("OAuthClientMetadata must include at least one redirect_uri")
        redirect_uri = _validate_redirect_uri(redirect_uris[0])

        effective_scope = scope or self.client_metadata.scope
        if effective_scope is None and self._prm and self._prm.scopes_supported:
            effective_scope = " ".join(self._prm.scopes_supported)

        code_verifier, code_challenge = _generate_pkce_pair()
        state = secrets.token_urlsafe(32)

        auth_params: dict[str, str] = {
            "response_type": "code",
            "client_id": client_info.client_id,
            "redirect_uri": redirect_uri,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "state": state,
            "resource": self._resource,
        }
        if effective_scope:
            auth_params["scope"] = effective_scope

        sep = "&" if "?" in as_meta.authorization_endpoint else "?"
        auth_url = f"{as_meta.authorization_endpoint}{sep}{urlencode(auth_params)}"

        await self.redirect_handler(auth_url)
        with anyio.fail_after(self.timeout):
            callback_result = await self.callback_handler()

        if isinstance(callback_result, AuthorizationCodeResult):
            code = callback_result.code
            returned_state = callback_result.state
            returned_iss = callback_result.iss
        else:
            code, returned_state = callback_result
            returned_iss = None

        if returned_state is None or not secrets.compare_digest(returned_state, state):
            raise OAuthFlowError("OAuth state parameter mismatch")
        if returned_iss is not None and returned_iss != as_meta.issuer:
            raise OAuthFlowError("OAuth issuer parameter mismatch")

        form: dict[str, str] = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": code_verifier,
            "resource": self._resource,
        }
        token_req = _build_token_request(
            as_meta.token_endpoint,
            form,
            client_id=client_info.client_id,
            client_secret=client_info.client_secret,
            auth_method=client_info.token_endpoint_auth_method,
        )
        token_resp = yield token_req
        await token_resp.aread()
        tokens = _parse_token_response(token_resp)
        await self.storage.set_tokens(tokens)
        self._record_expiry(tokens)

    async def async_auth_flow(
        self, request: httpx.Request
    ) -> AsyncGenerator[httpx.Request, httpx.Response]:
        # Attach existing token (and proactively refresh if known expired).
        tokens = await self.storage.get_tokens()
        if tokens is not None and self._is_token_expired() and tokens.refresh_token:
            async with self._lock:
                tokens = await self.storage.get_tokens()
                if tokens is not None and self._is_token_expired() and tokens.refresh_token:
                    if self._as_metadata is not None:
                        gen_ref = self._try_refresh(tokens.refresh_token)
                        try:
                            req = await gen_ref.asend(None)  # type: ignore[arg-type]
                            while True:
                                resp = yield req
                                req = await gen_ref.asend(resp)
                        except StopAsyncIteration:
                            pass
                        tokens = await self.storage.get_tokens()

        if tokens is not None:
            request.headers["Authorization"] = f"Bearer {tokens.access_token}"

        response = yield request

        if response.status_code == 401:
            www_params = parse_www_authenticate(
                response.headers.get("www-authenticate", "")
            )
            resource_metadata_url = www_params.get("resource_metadata")
            challenge_scope = www_params.get("scope")

            async with self._lock:
                gen_disc = self._ensure_discovered(resource_metadata_url)
                try:
                    req = await gen_disc.asend(None)  # type: ignore[arg-type]
                    while True:
                        resp = yield req
                        req = await gen_disc.asend(resp)
                except StopAsyncIteration:
                    pass

                refreshed = False
                current_tokens = await self.storage.get_tokens()
                if current_tokens is not None and current_tokens.refresh_token:
                    previous_access = current_tokens.access_token
                    gen_ref = self._try_refresh(
                        current_tokens.refresh_token, scope=challenge_scope
                    )
                    try:
                        req = await gen_ref.asend(None)  # type: ignore[arg-type]
                        while True:
                            resp = yield req
                            req = await gen_ref.asend(resp)
                    except StopAsyncIteration:
                        pass
                    updated = await self.storage.get_tokens()
                    if updated is not None and updated.access_token != previous_access:
                        refreshed = True

                if not refreshed:
                    gen_auth = self._authorize_pkce(scope=challenge_scope)
                    try:
                        req = await gen_auth.asend(None)  # type: ignore[arg-type]
                        while True:
                            resp = yield req
                            req = await gen_auth.asend(resp)
                    except StopAsyncIteration:
                        pass

                final_tokens = await self.storage.get_tokens()
                if final_tokens is not None:
                    request.headers["Authorization"] = (
                        f"Bearer {final_tokens.access_token}"
                    )

            yield request
            return

        if response.status_code == 403 and is_insufficient_scope(response.headers):
            www_params = parse_www_authenticate(
                response.headers.get("www-authenticate", "")
            )
            resource_metadata_url = www_params.get("resource_metadata")
            challenge_scope = www_params.get("scope")

            async with self._lock:
                gen_disc = self._ensure_discovered(resource_metadata_url)
                try:
                    req = await gen_disc.asend(None)  # type: ignore[arg-type]
                    while True:
                        resp = yield req
                        req = await gen_disc.asend(resp)
                except StopAsyncIteration:
                    pass

                gen_auth = self._authorize_pkce(scope=challenge_scope)
                try:
                    req = await gen_auth.asend(None)  # type: ignore[arg-type]
                    while True:
                        resp = yield req
                        req = await gen_auth.asend(resp)
                except StopAsyncIteration:
                    pass

                final_tokens = await self.storage.get_tokens()
                if final_tokens is not None:
                    request.headers["Authorization"] = (
                        f"Bearer {final_tokens.access_token}"
                    )

            yield request


class ClientCredentialsAuth(httpx.Auth):
    """Unattended OAuth 2.1 client_credentials httpx.Auth provider."""

    requires_response_body = True

    def __init__(
        self,
        *,
        client_id: str,
        client_secret: str,
        token_url: str | None = None,
        scope: str | None = None,
        resource: str | None = None,
        server_url: str | None = None,
        token_endpoint_auth_method: Literal[
            "client_secret_basic", "client_secret_post"
        ] = "client_secret_basic",
        storage: TokenStorage | None = None,
    ) -> None:
        if not client_id:
            raise ValueError("client_id must be non-empty")
        if not client_secret:
            raise ValueError("client_secret must be non-empty")
        self.client_id = client_id
        self.client_secret = client_secret
        self.token_url = token_url
        self.scope = scope
        self.resource = resource
        self.server_url = server_url
        self.token_endpoint_auth_method = token_endpoint_auth_method
        self.storage: TokenStorage = storage if storage is not None else InMemoryTokenStorage()

        self._lock = anyio.Lock()
        self._discovered_token_url: str | None = token_url
        self._discovered_resource: str | None = (
            _canonical_resource_url(resource)
            if resource
            else (_canonical_resource_url(server_url) if server_url else None)
        )
        self._token_expiry_time: float | None = None

    def _is_token_expired(self) -> bool:
        if self._token_expiry_time is None:
            return False
        return time.time() >= (self._token_expiry_time - 10.0)

    async def _discover_token_endpoint(
        self, request_url: str, resource_metadata_url: str | None = None
    ) -> AsyncGenerator[httpx.Request, httpx.Response]:
        if self._discovered_token_url is not None:
            return

        target_url = self.server_url or request_url
        prm: ProtectedResourceMetadata | None = None
        candidates: list[str] = []
        if resource_metadata_url:
            candidates.append(resource_metadata_url)
        for url in _prm_discovery_urls(target_url):
            if url not in candidates:
                candidates.append(url)

        for url in candidates:
            resp = yield httpx.Request("GET", url, headers={"Accept": "application/json"})
            await resp.aread()
            if resp.status_code == 200:
                try:
                    data = resp.json()
                except ValueError:
                    continue
                if isinstance(data, Mapping):
                    prm = ProtectedResourceMetadata.from_dict(data)
                    if self._discovered_resource is None:
                        self._discovered_resource = _canonical_resource_url(prm.resource)
                    break

        if prm is not None and prm.authorization_servers:
            issuer_url = prm.authorization_servers[0]
        else:
            parsed = urlsplit(target_url)
            issuer_url = f"{parsed.scheme}://{parsed.netloc}"

        for url in _as_metadata_discovery_urls(issuer_url):
            resp = yield httpx.Request("GET", url, headers={"Accept": "application/json"})
            await resp.aread()
            if resp.status_code == 200:
                try:
                    data = resp.json()
                except ValueError:
                    continue
                if isinstance(data, Mapping):
                    as_meta = OAuthMetadata.from_dict(data)
                    if as_meta.token_endpoint:
                        self._discovered_token_url = as_meta.token_endpoint
                        return

        raise OAuthFlowError(
            f"Failed to discover token_endpoint for {target_url!r}"
        )

    async def _fetch_token(
        self,
        request_url: str,
        *,
        scope: str | None = None,
        resource_metadata_url: str | None = None,
    ) -> AsyncGenerator[httpx.Request, httpx.Response]:
        gen_disc = self._discover_token_endpoint(
            request_url, resource_metadata_url=resource_metadata_url
        )
        try:
            req = await gen_disc.asend(None)  # type: ignore[arg-type]
            while True:
                resp = yield req
                req = await gen_disc.asend(resp)
        except StopAsyncIteration:
            pass

        if not self._discovered_token_url:
            raise OAuthFlowError("No token_url available for client_credentials flow")

        form: dict[str, str] = {"grant_type": "client_credentials"}
        effective_scope = scope or self.scope
        if effective_scope:
            form["scope"] = effective_scope
        if self._discovered_resource:
            form["resource"] = self._discovered_resource

        token_req = _build_token_request(
            self._discovered_token_url,
            form,
            client_id=self.client_id,
            client_secret=self.client_secret,
            auth_method=self.token_endpoint_auth_method,
        )
        token_resp = yield token_req
        await token_resp.aread()
        tokens = _parse_token_response(token_resp)
        await self.storage.set_tokens(tokens)
        if tokens.expires_in is not None:
            self._token_expiry_time = time.time() + tokens.expires_in
        else:
            self._token_expiry_time = None

    async def async_auth_flow(
        self, request: httpx.Request
    ) -> AsyncGenerator[httpx.Request, httpx.Response]:
        tokens = await self.storage.get_tokens()
        if tokens is None or self._is_token_expired():
            async with self._lock:
                tokens = await self.storage.get_tokens()
                if tokens is None or self._is_token_expired():
                    gen = self._fetch_token(str(request.url))
                    try:
                        req = await gen.asend(None)  # type: ignore[arg-type]
                        while True:
                            resp = yield req
                            req = await gen.asend(resp)
                    except StopAsyncIteration:
                        pass
                    tokens = await self.storage.get_tokens()

        if tokens is not None:
            request.headers["Authorization"] = f"Bearer {tokens.access_token}"

        response = yield request

        if response.status_code == 401 or (
            response.status_code == 403 and is_insufficient_scope(response.headers)
        ):
            www_params = parse_www_authenticate(
                response.headers.get("www-authenticate", "")
            )
            async with self._lock:
                gen = self._fetch_token(
                    str(request.url),
                    scope=www_params.get("scope"),
                    resource_metadata_url=www_params.get("resource_metadata"),
                )
                try:
                    req = await gen.asend(None)  # type: ignore[arg-type]
                    while True:
                        resp = yield req
                        req = await gen.asend(resp)
                except StopAsyncIteration:
                    pass
                refreshed = await self.storage.get_tokens()
                if refreshed is not None:
                    request.headers["Authorization"] = (
                        f"Bearer {refreshed.access_token}"
                    )
            yield request


__all__ = [
    "AccessToken",
    "AuthorizationCodeResult",
    "BearerAuth",
    "BearerAuthMiddleware",
    "ClientCredentialsAuth",
    "InMemoryTokenStorage",
    "OAuthClientInformationFull",
    "OAuthClientMetadata",
    "OAuthClientProvider",
    "OAuthFlowError",
    "OAuthMetadata",
    "OAuthRegistrationError",
    "OAuthToken",
    "OAuthTokenError",
    "ProtectedResourceMetadata",
    "TokenStorage",
    "TokenVerifier",
    "format_www_authenticate",
    "is_insufficient_scope",
    "parse_www_authenticate",
    "protected_resource_metadata_app",
]
