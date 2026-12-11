"""MCP-aligned OAuth 2.1 client tests (RFC 9728 / RFC 8414 / RFC 7591 / RFC 8707)."""

from __future__ import annotations

import base64
import hashlib
import json
import unittest
from urllib.parse import parse_qs, urlsplit

import anyio
import httpx

from agenthooksprotocol import Hooks, capability, event, tool
from agenthooksprotocol.auth import AuthenticatedHTTPTransport, BearerAuth as AuthBearerAuth
from agenthooksprotocol.oauth import (
    AuthorizationCodeResult,
    BearerAuth,
    ClientCredentialsAuth,
    InMemoryTokenStorage,
    OAuthClientInformationFull,
    OAuthClientMetadata,
    OAuthClientProvider,
    OAuthFlowError,
    OAuthToken,
    TokenStorage,
    parse_www_authenticate,
)
from agenthooksprotocol.permission import Permission
from agenthooksprotocol.transports.http import HTTPTransport
from test_interop import request as _wire_request


def _intercept_request() -> dict[str, object]:
    value = _wire_request()
    value["id"] = value["params"]["event"]["id"] = "oauth-req-1"
    return value


def _allow_response(req_id: str = "oauth-req-1") -> dict[str, object]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {
            "protocolVersion": "draft",
            "effects": [{"type": "allow"}],
        },
    }


class OAuthClientProviderTests(unittest.TestCase):
    def test_full_pkce_flow_refresh_and_insufficient_scope_step_up(self) -> None:
        async def run() -> None:
            server_url = "https://hooks.example.com/ahp"
            prm_url = "https://hooks.example.com/.well-known/oauth-protected-resource/ahp"
            issuer = "https://auth.example.com"
            auth_endpoint = f"{issuer}/authorize"
            token_endpoint = f"{issuer}/token"

            storage = InMemoryTokenStorage(
                client_info=OAuthClientInformationFull(
                    client_id="pre-registered-client",
                    redirect_uris=["http://127.0.0.1:8765/callback"],
                    token_endpoint_auth_method="none",
                )
            )
            captured_auth_urls: list[str] = []
            pending_state: list[str] = []
            token_requests: list[dict[str, list[str]]] = []
            resource_tokens_seen: list[str | None] = []

            async def redirect_handler(url: str) -> None:
                captured_auth_urls.append(url)
                qs = parse_qs(urlsplit(url).query)
                pending_state.append(qs["state"][0])

            callback_calls = 0

            async def callback_handler() -> AuthorizationCodeResult | tuple[str, str | None]:
                nonlocal callback_calls
                callback_calls += 1
                if callback_calls == 1:
                    return AuthorizationCodeResult(
                        code="code-initial",
                        state=pending_state[-1],
                        iss=issuer,
                    )
                # Also verify MCP tuple[str, str | None] return shape.
                return ("code-stepup", pending_state[-1])

            async def mock_handler(request: httpx.Request) -> httpx.Response:
                url = str(request.url)
                if url == prm_url:
                    return httpx.Response(
                        200,
                        json={
                            "resource": server_url,
                            "authorization_servers": [issuer],
                            "scopes_supported": ["hooks:read"],
                        },
                    )
                if url == f"{issuer}/.well-known/oauth-authorization-server":
                    return httpx.Response(
                        200,
                        json={
                            "issuer": issuer,
                            "authorization_endpoint": auth_endpoint,
                            "token_endpoint": token_endpoint,
                            "code_challenge_methods_supported": ["S256"],
                        },
                    )
                if url == token_endpoint:
                    form = parse_qs(request.content.decode("utf-8"))
                    token_requests.append(form)
                    grant = form["grant_type"][0]
                    if grant == "authorization_code":
                        code = form["code"][0]
                        if code == "code-initial":
                            return httpx.Response(
                                200,
                                json={
                                    "access_token": "tok-initial",
                                    "token_type": "Bearer",
                                    "expires_in": 3600,
                                    "refresh_token": "ref-1",
                                    "scope": "hooks:read",
                                },
                            )
                        if code == "code-stepup":
                            return httpx.Response(
                                200,
                                json={
                                    "access_token": "tok-stepup",
                                    "token_type": "Bearer",
                                    "expires_in": 3600,
                                    "refresh_token": "ref-2",
                                    "scope": "hooks:write",
                                },
                            )
                    if grant == "refresh_token":
                        return httpx.Response(
                            200,
                            json={
                                "access_token": "tok-refreshed",
                                "token_type": "Bearer",
                                "expires_in": 3600,
                            },
                        )
                    return httpx.Response(400, json={"error": "unsupported_grant_type"})

                if url == server_url:
                    auth_hdr = request.headers.get("authorization")
                    resource_tokens_seen.append(auth_hdr)
                    if auth_hdr is None:
                        return httpx.Response(
                            401,
                            headers={
                                "WWW-Authenticate": f'Bearer resource_metadata="{prm_url}"'
                            },
                        )
                    if auth_hdr == "Bearer tok-initial":
                        # First authorized call succeeds; second simulates expiry (401).
                        if resource_tokens_seen.count("Bearer tok-initial") == 1:
                            return httpx.Response(200, json={"ok": "initial"})
                        return httpx.Response(
                            401,
                            headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
                        )
                    if auth_hdr == "Bearer tok-refreshed":
                        # Simulate step-up requirement (403 insufficient_scope).
                        if resource_tokens_seen.count("Bearer tok-refreshed") == 1:
                            return httpx.Response(200, json={"ok": "refreshed"})
                        return httpx.Response(
                            403,
                            headers={
                                "WWW-Authenticate": (
                                    'Bearer error="insufficient_scope", '
                                    'scope="hooks:write"'
                                )
                            },
                        )
                    if auth_hdr == "Bearer tok-stepup":
                        return httpx.Response(200, json={"ok": "stepup"})
                return httpx.Response(404)

            provider = OAuthClientProvider(
                server_url=server_url,
                client_metadata=OAuthClientMetadata(
                    redirect_uris=["http://127.0.0.1:8765/callback"],
                    client_name="test-harness",
                ),
                storage=storage,
                redirect_handler=redirect_handler,
                callback_handler=callback_handler,
            )

            async with httpx.AsyncClient(
                transport=httpx.MockTransport(mock_handler), auth=provider
            ) as client:
                # 1. Initial 401 -> PRM -> AS metadata -> PKCE S256 -> replay
                r1 = await client.post(server_url, json={"step": 1})
                self.assertEqual(r1.status_code, 200)
                self.assertEqual(r1.json(), {"ok": "initial"})

                # Verify PKCE S256 challenge matches verifier sent to token endpoint.
                auth_qs = parse_qs(urlsplit(captured_auth_urls[0]).query)
                self.assertEqual(auth_qs["code_challenge_method"], ["S256"])
                self.assertEqual(auth_qs["resource"], [server_url])
                self.assertEqual(auth_qs["scope"], ["hooks:read"])
                verifier = token_requests[0]["code_verifier"][0]
                expected_challenge = (
                    base64.urlsafe_b64encode(
                        hashlib.sha256(verifier.encode("ascii")).digest()
                    )
                    .rstrip(b"=")
                    .decode("ascii")
                )
                self.assertEqual(auth_qs["code_challenge"][0], expected_challenge)
                self.assertEqual(token_requests[0]["resource"], [server_url])

                # 2. Second request gets 401 -> refresh_token grant -> replay
                r2 = await client.post(server_url, json={"step": 2})
                self.assertEqual(r2.status_code, 200)
                self.assertEqual(r2.json(), {"ok": "refreshed"})
                self.assertEqual(token_requests[1]["grant_type"], ["refresh_token"])
                self.assertEqual(token_requests[1]["refresh_token"], ["ref-1"])
                # Fallback refresh_token preserved when server omits it.
                stored = await storage.get_tokens()
                assert stored is not None
                self.assertEqual(stored.refresh_token, "ref-1")

                # 3. Third request gets 403 insufficient_scope -> step-up auth -> replay
                r3 = await client.post(server_url, json={"step": 3})
                self.assertEqual(r3.status_code, 200)
                self.assertEqual(r3.json(), {"ok": "stepup"})
                stepup_qs = parse_qs(urlsplit(captured_auth_urls[1]).query)
                self.assertEqual(stepup_qs["scope"], ["hooks:write"])

        anyio.run(run)

    def test_cimd_and_dcr_selection_and_loopback_redirects(self) -> None:
        async def run() -> None:
            # --- Case A: CIMD with localhost redirect ---
            server_url = "https://api.example.com/hooks"
            issuer = "https://id.example.com"
            cimd_url = "https://client.example.com/oauth/client.json"
            dcr_called = False
            pending_state: list[str] = []

            async def redirect_handler(url: str) -> None:
                qs = parse_qs(urlsplit(url).query)
                pending_state.append(qs["state"][0])

            async def callback_handler() -> tuple[str, str | None]:
                return ("code-cimd", pending_state[-1])

            async def cimd_handler(request: httpx.Request) -> httpx.Response:
                nonlocal dcr_called
                url = str(request.url)
                if url.endswith("/.well-known/oauth-protected-resource/hooks"):
                    return httpx.Response(
                        200,
                        json={
                            "resource": server_url,
                            "authorization_servers": [issuer],
                        },
                    )
                if url == f"{issuer}/.well-known/oauth-authorization-server":
                    return httpx.Response(
                        200,
                        json={
                            "issuer": issuer,
                            "authorization_endpoint": f"{issuer}/auth",
                            "token_endpoint": f"{issuer}/token",
                            "registration_endpoint": f"{issuer}/register",
                            "client_id_metadata_document_supported": True,
                            "code_challenge_methods_supported": ["S256"],
                        },
                    )
                if url == f"{issuer}/register":
                    dcr_called = True
                    return httpx.Response(500)
                if url == f"{issuer}/token":
                    form = parse_qs(request.content.decode("utf-8"))
                    self.assertEqual(form["client_id"], [cimd_url])
                    return httpx.Response(
                        200, json={"access_token": "tok-cimd", "token_type": "Bearer"}
                    )
                if request.headers.get("authorization") == "Bearer tok-cimd":
                    return httpx.Response(200, json={"mode": "cimd"})
                return httpx.Response(401, headers={"WWW-Authenticate": "Bearer"})

            storage_cimd = InMemoryTokenStorage()
            provider_cimd = OAuthClientProvider(
                server_url=server_url,
                client_metadata=OAuthClientMetadata(
                    redirect_uris=["http://localhost:9999/cb"],
                ),
                storage=storage_cimd,
                redirect_handler=redirect_handler,
                callback_handler=callback_handler,
                client_metadata_url=cimd_url,
            )
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(cimd_handler), auth=provider_cimd
            ) as client:
                resp = await client.get(server_url)
                self.assertEqual(resp.status_code, 200)
                self.assertFalse(dcr_called)
                info = await storage_cimd.get_client_info()
                assert info is not None
                self.assertEqual(info.client_id, cimd_url)

            # --- Case B: DCR with [::1] IPv6 loopback redirect ---
            dcr_payloads: list[dict[str, object]] = []

            async def dcr_handler(request: httpx.Request) -> httpx.Response:
                url = str(request.url)
                if url.endswith("/.well-known/oauth-protected-resource/hooks"):
                    return httpx.Response(
                        200,
                        json={
                            "resource": server_url,
                            "authorization_servers": [issuer],
                        },
                    )
                if url == f"{issuer}/.well-known/oauth-authorization-server":
                    return httpx.Response(
                        200,
                        json={
                            "issuer": issuer,
                            "authorization_endpoint": f"{issuer}/auth",
                            "token_endpoint": f"{issuer}/token",
                            "registration_endpoint": f"{issuer}/register",
                            "code_challenge_methods_supported": ["S256"],
                        },
                    )
                if url == f"{issuer}/register":
                    body = json.loads(request.content)
                    dcr_payloads.append(body)
                    return httpx.Response(
                        201,
                        json={
                            "client_id": "dcr-client-42",
                            "redirect_uris": body["redirect_uris"],
                            "token_endpoint_auth_method": "none",
                        },
                    )
                if url == f"{issuer}/token":
                    form = parse_qs(request.content.decode("utf-8"))
                    self.assertEqual(form["client_id"], ["dcr-client-42"])
                    return httpx.Response(
                        200, json={"access_token": "tok-dcr", "token_type": "Bearer"}
                    )
                if request.headers.get("authorization") == "Bearer tok-dcr":
                    return httpx.Response(200, json={"mode": "dcr"})
                return httpx.Response(401, headers={"WWW-Authenticate": "Bearer"})

            storage_dcr = InMemoryTokenStorage()
            provider_dcr = OAuthClientProvider(
                server_url=server_url,
                client_metadata=OAuthClientMetadata(
                    redirect_uris=["http://[::1]:9999/cb"],
                    client_name="dcr-harness",
                ),
                storage=storage_dcr,
                redirect_handler=redirect_handler,
                callback_handler=callback_handler,
            )
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(dcr_handler), auth=provider_dcr
            ) as client:
                resp = await client.get(server_url)
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(len(dcr_payloads), 1)
                info = await storage_dcr.get_client_info()
                assert info is not None
                self.assertEqual(info.client_id, "dcr-client-42")

            # --- Case C: Non-loopback http redirect URI rejected ---
            bad_provider = OAuthClientProvider(
                server_url=server_url,
                client_metadata=OAuthClientMetadata(
                    redirect_uris=["http://evil.example.com/cb"],
                ),
                storage=InMemoryTokenStorage(
                    client_info=OAuthClientInformationFull(
                        client_id="c1",
                        redirect_uris=["http://evil.example.com/cb"],
                    )
                ),
                redirect_handler=redirect_handler,
                callback_handler=callback_handler,
            )
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(dcr_handler), auth=bad_provider
            ) as client:
                with self.assertRaises(OAuthFlowError):
                    await client.get(server_url)

        anyio.run(run)

    def test_state_and_issuer_mismatch_rejected(self) -> None:
        async def run() -> None:
            server_url = "https://hooks.example.com/ahp"
            issuer = "https://auth.example.com"
            pending_state: list[str] = []

            async def redirect_handler(url: str) -> None:
                pending_state.append(parse_qs(urlsplit(url).query)["state"][0])

            async def wrong_state_cb() -> tuple[str, str | None]:
                return ("code-1", "wrong-state")

            async def wrong_iss_cb() -> AuthorizationCodeResult:
                return AuthorizationCodeResult(
                    code="code-1",
                    state=pending_state[-1],
                    iss="https://other-issuer.example.com",
                )

            async def handler(request: httpx.Request) -> httpx.Response:
                url = str(request.url)
                if "/.well-known/oauth-protected-resource" in url:
                    return httpx.Response(
                        200,
                        json={"resource": server_url, "authorization_servers": [issuer]},
                    )
                if "/.well-known/oauth-authorization-server" in url:
                    return httpx.Response(
                        200,
                        json={
                            "issuer": issuer,
                            "authorization_endpoint": f"{issuer}/auth",
                            "token_endpoint": f"{issuer}/token",
                        },
                    )
                return httpx.Response(401, headers={"WWW-Authenticate": "Bearer"})

            for cb in (wrong_state_cb, wrong_iss_cb):
                provider = OAuthClientProvider(
                    server_url=server_url,
                    client_metadata=OAuthClientMetadata(
                        redirect_uris=["http://127.0.0.1:8000/cb"]
                    ),
                    storage=InMemoryTokenStorage(
                        client_info=OAuthClientInformationFull(
                            client_id="cid",
                            redirect_uris=["http://127.0.0.1:8000/cb"],
                        )
                    ),
                    redirect_handler=redirect_handler,
                    callback_handler=cb,
                )
                async with httpx.AsyncClient(
                    transport=httpx.MockTransport(handler), auth=provider
                ) as client:
                    with self.assertRaises(OAuthFlowError):
                        await client.get(server_url)

        anyio.run(run)


class ClientCredentialsAuthTests(unittest.TestCase):
    def test_direct_token_url_basic_auth_and_reauth_on_401(self) -> None:
        async def run() -> None:
            token_url = "https://auth.example.com/token"
            resource_url = "https://hooks.example.com/ahp"
            token_calls = 0

            async def handler(request: httpx.Request) -> httpx.Response:
                nonlocal token_calls
                if str(request.url) == token_url:
                    token_calls += 1
                    expected_basic = "Basic " + base64.b64encode(
                        b"svc-client:svc-secret"
                    ).decode("ascii")
                    self.assertEqual(request.headers.get("authorization"), expected_basic)
                    form = parse_qs(request.content.decode("utf-8"))
                    self.assertEqual(form["grant_type"], ["client_credentials"])
                    self.assertEqual(form["resource"], [resource_url])
                    return httpx.Response(
                        200,
                        json={
                            "access_token": f"m2m-tok-{token_calls}",
                            "token_type": "Bearer",
                            "expires_in": 3600,
                        },
                    )
                if request.headers.get("authorization") == "Bearer m2m-tok-1":
                    return httpx.Response(401, headers={"WWW-Authenticate": "Bearer"})
                if request.headers.get("authorization") == "Bearer m2m-tok-2":
                    return httpx.Response(200, json={"ok": True})
                return httpx.Response(401)

            auth = ClientCredentialsAuth(
                token_url=token_url,
                client_id="svc-client",
                client_secret="svc-secret",
                scope="hooks:intercept",
                resource=resource_url,
            )
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(handler), auth=auth
            ) as client:
                resp = await client.post(resource_url, json={"hello": "world"})
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(token_calls, 2)

        anyio.run(run)

    def test_discovery_and_client_secret_post(self) -> None:
        async def run() -> None:
            resource_url = "https://hooks.example.com/ahp"
            issuer = "https://auth.example.com"

            async def handler(request: httpx.Request) -> httpx.Response:
                url = str(request.url)
                if url == "https://hooks.example.com/.well-known/oauth-protected-resource/ahp":
                    return httpx.Response(
                        200,
                        json={"resource": resource_url, "authorization_servers": [issuer]},
                    )
                if url == f"{issuer}/.well-known/oauth-authorization-server":
                    return httpx.Response(
                        200,
                        json={
                            "issuer": issuer,
                            "token_endpoint": f"{issuer}/token",
                        },
                    )
                if url == f"{issuer}/token":
                    form = parse_qs(request.content.decode("utf-8"))
                    self.assertEqual(form["client_id"], ["post-client"])
                    self.assertEqual(form["client_secret"], ["post-secret"])
                    return httpx.Response(
                        200, json={"access_token": "post-tok", "token_type": "Bearer"}
                    )
                if request.headers.get("authorization") == "Bearer post-tok":
                    return httpx.Response(200, json={"ok": True})
                return httpx.Response(401)

            auth = ClientCredentialsAuth(
                client_id="post-client",
                client_secret="post-secret",
                server_url=resource_url,
                token_endpoint_auth_method="client_secret_post",
            )
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(handler), auth=auth
            ) as client:
                resp = await client.post(resource_url, json={})
                self.assertEqual(resp.status_code, 200)

        anyio.run(run)


class DuckTypingAndDirectHttpxAuthTests(unittest.TestCase):
    def test_plain_httpx_auth_works_directly_with_ahp_transports_and_hooks(self) -> None:
        """A plain httpx.Auth subclass (e.g. mcp.client.auth.OAuthClientProvider)
        must work directly with HTTPTransport, AuthenticatedHTTPTransport, and Hooks
        with zero adapter.
        """

        class ForeignHttpxAuth(httpx.Auth):
            def __init__(self, token: str) -> None:
                self._token = token

            async def async_auth_flow(self, request: httpx.Request):
                request.headers["Authorization"] = f"Bearer {self._token}"
                yield request

        async def run() -> None:
            seen_headers: list[str | None] = []

            async def handler(request: httpx.Request) -> httpx.Response:
                seen_headers.append(request.headers.get("authorization"))
                body = json.loads(request.content)
                return httpx.Response(200, json=_allow_response(body["id"]))

            foreign_auth = ForeignHttpxAuth("foreign-mcp-token")

            # 1. HTTPTransport(..., auth=foreign_auth)
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(handler)
            ) as client:
                transport = HTTPTransport(
                    "https://hook.example.com/ahp",
                    client=client,
                    auth=foreign_auth,
                )
                result = await transport.request(_intercept_request())
                self.assertEqual(result["id"], "oauth-req-1")
                self.assertEqual(seen_headers[-1], "Bearer foreign-mcp-token")

                # 2. AuthenticatedHTTPTransport(..., auth=foreign_auth)
                backend = {
                    "id": "b1",
                    "transport": {"type": "http", "url": "https://hook.example.com/ahp"},
                }
                authed_transport = AuthenticatedHTTPTransport(
                    "https://hook.example.com/ahp",
                    backend=backend,
                    auth=foreign_auth,
                    client=client,
                )
                await authed_transport.request(_intercept_request())
                self.assertEqual(seen_headers[-1], "Bearer foreign-mcp-token")

                # 3. AuthenticatedHTTPTransport(..., auth_provider=foreign_auth)
                authed_via_provider = AuthenticatedHTTPTransport(
                    "https://hook.example.com/ahp",
                    backend=backend,
                    auth_provider=foreign_auth,
                    client=client,
                )
                await authed_via_provider.request(_intercept_request())
                self.assertEqual(seen_headers[-1], "Bearer foreign-mcp-token")

                # 4. Hooks(..., auth=foreign_auth, transport=HTTPTransport(...))
                config = {
                    "protocolVersion": "draft",
                    "hooks": [
                        {
                            "id": "org.example.b1",
                            "transport": {
                                "type": "http",
                                "url": "https://hook.example.com/ahp",
                            },
                            "subscriptions": [
                                {
                                    "events": ["tool.before"],
                                    "mode": "intercept",
                                    "timeoutMs": 1000,
                                    "failurePolicy": "fail-closed",
                                    "content": {"default": "metadata"},
                                }
                            ],
                        }
                    ],
                }
                async with Hooks(
                    config,
                    source="urn:test:duck-typing",
                    harness=event.Harness(name="test", version="1"),
                    capabilities=capability.HostCapabilities(
                        tool_before=capability.ToolBeforeCapabilities(
                            intercept=capability.ToolBeforeIntercept(allow=True)
                        )
                    ),
                    transport=HTTPTransport(
                        "https://hook.example.com/ahp", client=client
                    ),
                    auth=foreign_auth,
                ) as hooks:
                    outcome = await hooks.tool_before(
                        event.ToolBeforeInput(
                            call_id="c1",
                            path=tool.Path.NATIVE,
                            name="bash",
                            origin=tool.Origin.NATIVE,
                            input={"command": "ls"},
                        )
                    )
                    self.assertEqual(outcome.permission, Permission.ALLOW)
                    self.assertEqual(seen_headers[-1], "Bearer foreign-mcp-token")

                # 5. Configured Authorization header takes precedence over auth
                explicit_backend = {
                    "id": "b1",
                    "transport": {
                        "type": "http",
                        "url": "https://hook.example.com/ahp",
                        "headers": {"Authorization": "Bearer explicit-header"},
                    },
                }
                explicit_transport = AuthenticatedHTTPTransport(
                    "https://hook.example.com/ahp",
                    backend=explicit_backend,
                    auth=BearerAuth("should-not-override"),
                    client=client,
                )
                await explicit_transport.request(_intercept_request())
                self.assertEqual(seen_headers[-1], "Bearer explicit-header")

        anyio.run(run)

    def test_plain_token_storage_duck_type_works_with_oauth_client_provider(self) -> None:
        class DuckStorage:
            def __init__(self) -> None:
                self.tokens: OAuthToken | None = OAuthToken(access_token="duck-tok")
                self.client_info: OAuthClientInformationFull | None = None

            async def get_tokens(self) -> OAuthToken | None:
                return self.tokens

            async def set_tokens(self, tokens: OAuthToken) -> None:
                self.tokens = tokens

            async def get_client_info(self) -> OAuthClientInformationFull | None:
                return self.client_info

            async def set_client_info(
                self, client_info: OAuthClientInformationFull
            ) -> None:
                self.client_info = client_info

        storage = DuckStorage()
        self.assertIsInstance(storage, TokenStorage)
        self.assertIs(AuthBearerAuth, BearerAuth)

        async def run() -> None:
            seen: list[str | None] = []

            async def handler(request: httpx.Request) -> httpx.Response:
                seen.append(request.headers.get("authorization"))
                return httpx.Response(200, json={"ok": True})

            provider = OAuthClientProvider(
                server_url="https://hooks.example.com/ahp",
                client_metadata=OAuthClientMetadata(),
                storage=storage,
            )
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(handler), auth=provider
            ) as client:
                resp = await client.get("https://hooks.example.com/ahp")
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(seen, ["Bearer duck-tok"])

        anyio.run(run)

    def test_parse_www_authenticate(self) -> None:
        parsed = parse_www_authenticate(
            'Bearer error="insufficient_scope", scope="hooks:read hooks:write", '
            'resource_metadata="https://hooks.example.com/.well-known/oauth-protected-resource"'
        )
        self.assertEqual(parsed["error"], "insufficient_scope")
        self.assertEqual(parsed["scope"], "hooks:read hooks:write")
        self.assertEqual(
            parsed["resource_metadata"],
            "https://hooks.example.com/.well-known/oauth-protected-resource",
        )


if __name__ == "__main__":
    unittest.main()
