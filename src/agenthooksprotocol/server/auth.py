"""MCP-aligned ASGI OAuth 2.1 resource server helpers (RFC 9728 / RFC 6750).

Dependency-free ASGI primitives for protecting AHP HTTP hook endpoints with
OAuth Bearer tokens and serving Protected Resource Metadata.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping, MutableMapping, Sequence
from dataclasses import dataclass, field
import json
import time
from typing import Any, Protocol, TypeAlias, runtime_checkable

Scope: TypeAlias = MutableMapping[str, Any]
Receive: TypeAlias = Callable[[], Awaitable[MutableMapping[str, Any]]]
Send: TypeAlias = Callable[[MutableMapping[str, Any]], Awaitable[None]]
ASGIApp: TypeAlias = Callable[[Scope, Receive, Send], Awaitable[None]]


@dataclass
class ProtectedResourceMetadata:
    """RFC 9728 OAuth 2.0 Protected Resource Metadata."""

    resource: str
    authorization_servers: list[str] = field(default_factory=list)
    jwks_uri: str | None = None
    scopes_supported: list[str] | None = None
    bearer_methods_supported: list[str] | None = None
    resource_signing_alg_values_supported: list[str] | None = None
    resource_name: str | None = None
    resource_documentation: str | None = None
    resource_policy_uri: str | None = None
    resource_tos_uri: str | None = None
    tls_client_certificate_bound_access_tokens: bool | None = None
    authorization_details_types_supported: list[str] | None = None
    dpop_signing_alg_values_supported: list[str] | None = None
    dpop_bound_access_tokens_required: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "resource": self.resource,
            "authorization_servers": list(self.authorization_servers),
        }
        optional_fields = (
            "jwks_uri",
            "scopes_supported",
            "bearer_methods_supported",
            "resource_signing_alg_values_supported",
            "resource_name",
            "resource_documentation",
            "resource_policy_uri",
            "resource_tos_uri",
            "tls_client_certificate_bound_access_tokens",
            "authorization_details_types_supported",
            "dpop_signing_alg_values_supported",
            "dpop_bound_access_tokens_required",
        )
        for name in optional_fields:
            value = getattr(self, name)
            if value is not None:
                payload[name] = list(value) if isinstance(value, list) else value
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ProtectedResourceMetadata:
        resource = data.get("resource")
        if not isinstance(resource, str) or not resource:
            raise ValueError("ProtectedResourceMetadata requires a non-empty 'resource'")
        raw_servers = data.get("authorization_servers", [])
        if not isinstance(raw_servers, list) or not all(
            isinstance(item, str) for item in raw_servers
        ):
            raise ValueError("'authorization_servers' must be a list of strings")

        def _opt_str(key: str) -> str | None:
            val = data.get(key)
            return val if isinstance(val, str) else None

        def _opt_str_list(key: str) -> list[str] | None:
            val = data.get(key)
            if isinstance(val, list) and all(isinstance(x, str) for x in val):
                return list(val)
            return None

        def _opt_bool(key: str) -> bool | None:
            val = data.get(key)
            return val if isinstance(val, bool) else None

        return cls(
            resource=resource,
            authorization_servers=list(raw_servers),
            jwks_uri=_opt_str("jwks_uri"),
            scopes_supported=_opt_str_list("scopes_supported"),
            bearer_methods_supported=_opt_str_list("bearer_methods_supported"),
            resource_signing_alg_values_supported=_opt_str_list(
                "resource_signing_alg_values_supported"
            ),
            resource_name=_opt_str("resource_name"),
            resource_documentation=_opt_str("resource_documentation"),
            resource_policy_uri=_opt_str("resource_policy_uri"),
            resource_tos_uri=_opt_str("resource_tos_uri"),
            tls_client_certificate_bound_access_tokens=_opt_bool(
                "tls_client_certificate_bound_access_tokens"
            ),
            authorization_details_types_supported=_opt_str_list(
                "authorization_details_types_supported"
            ),
            dpop_signing_alg_values_supported=_opt_str_list(
                "dpop_signing_alg_values_supported"
            ),
            dpop_bound_access_tokens_required=_opt_bool(
                "dpop_bound_access_tokens_required"
            ),
        )


@dataclass(frozen=True)
class AccessToken:
    """Verified OAuth access token metadata (structural match to MCP AccessToken)."""

    token: str = field(repr=False)
    client_id: str
    scopes: list[str] = field(default_factory=list)
    expires_at: int | None = None
    resource: str | None = None


@runtime_checkable
class TokenVerifier(Protocol):
    """Verify a Bearer access token (structural match to MCP TokenVerifier)."""

    async def verify_token(self, token: str) -> AccessToken | None: ...


def _quote_param(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def format_www_authenticate(
    *,
    error: str | None = None,
    error_description: str | None = None,
    resource_metadata_url: str | None = None,
    scope: str | None = None,
    realm: str | None = None,
) -> str:
    """Format an RFC 6750 / RFC 9728 Bearer WWW-Authenticate header value."""
    params: list[str] = []
    if realm is not None:
        params.append(f"realm={_quote_param(realm)}")
    if error is not None:
        params.append(f"error={_quote_param(error)}")
    if error_description is not None:
        params.append(f"error_description={_quote_param(error_description)}")
    if resource_metadata_url is not None:
        params.append(f"resource_metadata={_quote_param(resource_metadata_url)}")
    if scope is not None:
        params.append(f"scope={_quote_param(scope)}")
    if not params:
        return "Bearer"
    return "Bearer " + ", ".join(params)


def protected_resource_metadata_app(
    metadata: ProtectedResourceMetadata,
) -> ASGIApp:
    """Return an ASGI app serving RFC 9728 Protected Resource Metadata with CORS."""
    payload = json.dumps(metadata.to_dict()).encode("utf-8")

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            raise ValueError("Only HTTP scopes are supported")
        method = str(scope.get("method", "GET")).upper()
        cors_headers: list[tuple[bytes, bytes]] = [
            (b"access-control-allow-origin", b"*"),
            (b"access-control-allow-methods", b"GET, OPTIONS"),
            (b"access-control-allow-headers", b"*"),
        ]
        if method == "OPTIONS":
            await send(
                {
                    "type": "http.response.start",
                    "status": 204,
                    "headers": cors_headers,
                }
            )
            await send({"type": "http.response.body", "body": b""})
            return
        if method != "GET":
            body = b'{"error":"method_not_allowed"}'
            await send(
                {
                    "type": "http.response.start",
                    "status": 405,
                    "headers": [
                        *cors_headers,
                        (b"allow", b"GET, OPTIONS"),
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(body)).encode("ascii")),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})
            return
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    *cors_headers,
                    (b"content-type", b"application/json"),
                    (b"cache-control", b"no-store"),
                    (b"content-length", str(len(payload)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": payload})

    return app


def _extract_bearer_token(scope: Scope) -> str | None:
    raw_headers = scope.get("headers", ())
    auth_values: list[str] = []
    for name, value in raw_headers:
        if isinstance(name, bytes) and name.lower() == b"authorization":
            try:
                auth_values.append(value.decode("latin-1"))
            except UnicodeDecodeError:
                return None
    if len(auth_values) != 1:
        return None
    parts = auth_values[0].strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    token = parts[1].strip()
    return token if token else None


async def _send_auth_error(
    send: Send,
    status: int,
    *,
    error: str,
    error_description: str,
    www_authenticate: str,
) -> None:
    body = json.dumps(
        {"error": error, "error_description": error_description}
    ).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"www-authenticate", www_authenticate.encode("latin-1")),
                (b"content-type", b"application/json"),
                (b"cache-control", b"no-store"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


class BearerAuthMiddleware:
    """ASGI middleware enforcing OAuth Bearer authentication via TokenVerifier."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        token_verifier: TokenVerifier,
        required_scopes: Sequence[str] = (),
        resource_metadata_url: str | None = None,
        expected_resource: str | None = None,
    ) -> None:
        self.app = app
        self.token_verifier = token_verifier
        self.required_scopes = tuple(required_scopes)
        self.resource_metadata_url = resource_metadata_url
        self.expected_resource = expected_resource

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        token = _extract_bearer_token(scope)
        if token is None:
            header = format_www_authenticate(
                error="invalid_token",
                error_description="Missing or invalid Bearer token",
                resource_metadata_url=self.resource_metadata_url,
                scope=" ".join(self.required_scopes) if self.required_scopes else None,
            )
            await _send_auth_error(
                send,
                401,
                error="invalid_token",
                error_description="Missing or invalid Bearer token",
                www_authenticate=header,
            )
            return

        access_token = await self.token_verifier.verify_token(token)
        if access_token is None:
            header = format_www_authenticate(
                error="invalid_token",
                error_description="Invalid access token",
                resource_metadata_url=self.resource_metadata_url,
            )
            await _send_auth_error(
                send,
                401,
                error="invalid_token",
                error_description="Invalid access token",
                www_authenticate=header,
            )
            return

        if access_token.expires_at is not None and access_token.expires_at <= time.time():
            header = format_www_authenticate(
                error="invalid_token",
                error_description="Access token expired",
                resource_metadata_url=self.resource_metadata_url,
            )
            await _send_auth_error(
                send,
                401,
                error="invalid_token",
                error_description="Access token expired",
                www_authenticate=header,
            )
            return

        if self.expected_resource is not None and (
            access_token.resource != self.expected_resource
        ):
            header = format_www_authenticate(
                error="invalid_token",
                error_description="Access token audience mismatch",
                resource_metadata_url=self.resource_metadata_url,
            )
            await _send_auth_error(
                send,
                401,
                error="invalid_token",
                error_description="Access token audience mismatch",
                www_authenticate=header,
            )
            return

        if self.required_scopes:
            granted = set(access_token.scopes)
            if any(required not in granted for required in self.required_scopes):
                required_scope_str = " ".join(self.required_scopes)
                header = format_www_authenticate(
                    error="insufficient_scope",
                    error_description="Insufficient scope",
                    resource_metadata_url=self.resource_metadata_url,
                    scope=required_scope_str,
                )
                await _send_auth_error(
                    send,
                    403,
                    error="insufficient_scope",
                    error_description="Insufficient scope",
                    www_authenticate=header,
                )
                return

        authed_scope: dict[str, Any] = dict(scope)
        authed_scope["auth"] = access_token
        await self.app(authed_scope, receive, send)


__all__ = [
    "AccessToken",
    "BearerAuthMiddleware",
    "ProtectedResourceMetadata",
    "TokenVerifier",
    "format_www_authenticate",
    "protected_resource_metadata_app",
]
