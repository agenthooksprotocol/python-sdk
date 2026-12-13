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
    JWT_BEARER_CLIENT_ASSERTION_TYPE,
    JWT_BEARER_GRANT_TYPE,
    JwtBearerAuth,
    OAuthClientInformationFull,
    OAuthClientMetadata,
    OAuthClientProvider,
    OAuthFlowError,
    OAuthMetadata,
    OAuthTokenEndpointError,
    OAuthTokenError,
    OAuthToken,
    PrivateKeyJWTOAuthProvider,
    TOKEN_EXCHANGE_GRANT_TYPE,
    TOKEN_TYPE_ACCESS_TOKEN,
    TOKEN_TYPE_ID_JAG,
    TOKEN_TYPE_ID_TOKEN,
    TokenExchangeAuth,
    TokenStorage,
    parse_www_authenticate,
    validate_endpoint_url,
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


class RefreshTests(unittest.TestCase):
    def test_session_owned_refresh(self) -> None:
        async def run() -> None:
            audience = "https://Hooks.example.com:443/path?tenant=%2F"
            issuer = "https://issuer.example.com"
            registration = OAuthClientInformationFull(
                client_id="https://client.example.com/id",
                client_secret="secret",
                token_endpoint_auth_method="client_secret_basic",
            )
            metadata = OAuthMetadata(issuer, token_endpoint=issuer + "/token")
            store = InMemoryTokenStorage()
            provider = OAuthClientProvider(audience, OAuthClientMetadata([]), store)
            entered = anyio.Event()
            release = anyio.Event()
            published: list[str | None] = []
            current = True
            publishing = anyio.Event()
            pause = False

            async def handler(request: httpx.Request) -> httpx.Response:
                form = parse_qs(request.content.decode())
                self.assertEqual(form["resource"], [audience])
                self.assertEqual(form["refresh_token"], ["leased"])
                self.assertEqual(
                    base64.b64decode(request.headers["Authorization"][6:]),
                    b"https%3A%2F%2Fclient.example.com%2Fid:secret",
                )
                entered.set()
                await release.wait()
                return httpx.Response(
                    200, json={"access_token": "new", "refresh_token": "rotated"}
                )

            async def publish(tokens: OAuthToken) -> bool:
                if pause:
                    publishing.set()
                    await anyio.sleep_forever()
                if not current:
                    return False
                published.append(tokens.refresh_token)
                return True

            async with (
                httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client,
                anyio.create_task_group() as group,
            ):

                def start(
                    seconds: float = 30,
                    resource: str = audience,
                    leased_client_id: str | None = registration.client_id,
                ):
                    return provider.start_refresh(
                        group,
                        client,
                        metadata=metadata,
                        client_info=registration,
                        leased_client_id=leased_client_id,
                        issuer=issuer,
                        resource=resource,
                        refresh_token="leased",
                        deadline=anyio.current_time() + seconds,
                        publish=publish,
                    )

                with self.assertRaisesRegex(OAuthFlowError, "mismatch"):
                    start(resource=audience.lower())
                with self.assertRaisesRegex(OAuthFlowError, "client ID mismatch"):
                    start(leased_client_id="different-client")
                await store.set_client_info(OAuthClientInformationFull("other-client"))
                with self.assertRaisesRegex(OAuthFlowError, "client ID mismatch"):
                    await start(leased_client_id=None).wait()
                await store.set_client_info(registration)
                with self.assertRaisesRegex(OAuthFlowError, "deadline"):
                    await start(-1).wait()
                self.assertFalse(entered.is_set())
                owner = start(leased_client_id=None)
                await entered.wait()
                await owner.shutdown()
                with self.assertRaisesRegex(OAuthFlowError, "cancelled"):
                    await owner.wait()
                owner = start()
                with anyio.CancelScope() as waiter:
                    waiter.cancel()
                    await owner.wait()
                self.assertTrue(waiter.cancelled_caught)
                release.set()
                self.assertIsNone(await owner.wait())
                self.assertIsNone(await owner.wait())
                pause = True
                interrupted = start()
                await publishing.wait()
                await interrupted.shutdown()
                pause = False
                current = False
                with self.assertRaisesRegex(OAuthFlowError, "no longer current"):
                    await start().wait()
                self.assertEqual(published, ["rotated"])
                self.assertIsNone(await store.get_tokens())

        for backend in ("asyncio", "trio"):
            anyio.run(run, backend=backend)

    def test_refresh_failures_do_not_open_browser(self) -> None:
        async def run() -> None:
            resource = "https://hooks.example.com"
            issuer = "https://issuer.example.com"

            async def handler(request: httpx.Request) -> httpx.Response:
                if "oauth-protected-resource" in request.url.path:
                    return httpx.Response(
                        200,
                        json={"resource": resource, "authorization_servers": [issuer]},
                    )
                if "oauth-authorization-server" in request.url.path:
                    return httpx.Response(
                        200,
                        json={
                            "issuer": issuer,
                            "token_endpoint": issuer + "/token",
                            "authorization_endpoint": issuer + "/authorize",
                            "code_challenge_methods_supported": ["plain"],
                        },
                    )
                if request.url.path == "/token":
                    return httpx.Response(
                        status,
                        headers={"Retry-After": "15"},
                        json={
                            "error": error,
                            "error_description": "sensitive",
                        },
                    )
                return httpx.Response(401)

            async def redirect(url: str) -> None:
                self.fail("Unexpected browser authorization")

            async def callback() -> tuple[str, str]:
                self.fail("Unexpected callback")

            for status, error, retry in [
                (400, "invalid_grant", False),
                (429, "invalid_grant", True),
                (400, "unknown", True),
                (503, None, True),
            ]:
                store = InMemoryTokenStorage(
                    client_info=OAuthClientInformationFull("cid")
                )
                provider = OAuthClientProvider(
                    resource, OAuthClientMetadata([]), store, redirect, callback
                )
                async with httpx.AsyncClient(
                    transport=httpx.MockTransport(handler), auth=provider
                ) as client:
                    with self.assertRaisesRegex(OAuthFlowError, "S256"):
                        await client.get(resource)
                    await store.set_tokens(OAuthToken("old", refresh_token="refresh"))
                    with self.assertRaises(OAuthTokenEndpointError) as caught:
                        await client.get(resource)
                    failure = caught.exception
                    self.assertIsInstance(failure, OAuthTokenError)
                    self.assertEqual(
                        (failure.status, failure.error, failure.retry_after),
                        (status, error, "15"),
                    )
                    self.assertTrue(failure.refresh)
                    self.assertEqual(failure.retryable, retry)
                    self.assertEqual(
                        failure.code, "provider_failed" if retry else "refresh_rejected"
                    )
                    self.assertNotIn("sensitive", str(failure))

        anyio.run(run)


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

            audience = "https://Hooks.example.com/ahp?tenant=%2f&empty="
            provider = OAuthClientProvider(
                server_url=audience + "#fragment",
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
                self.assertEqual(auth_qs["resource"], [audience])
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
                self.assertEqual(token_requests[0]["resource"], [audience])

                # 2. Second request gets 401 -> refresh_token grant -> replay
                r2 = await client.post(server_url, json={"step": 2})
                self.assertEqual(r2.status_code, 200)
                self.assertEqual(r2.json(), {"ok": "refreshed"})
                self.assertEqual(token_requests[1]["grant_type"], ["refresh_token"])
                self.assertEqual(token_requests[1]["resource"], [audience])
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

            async def missing_iss_cb() -> tuple[str, str]:
                return ("code-1", pending_state[-1])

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
                            "authorization_response_iss_parameter_supported": True,
                            "issuer": issuer,
                            "authorization_endpoint": f"{issuer}/auth",
                            "token_endpoint": f"{issuer}/token",
                        },
                    )
                return httpx.Response(401, headers={"WWW-Authenticate": "Bearer"})

            for cb in (wrong_state_cb, wrong_iss_cb, missing_iss_cb):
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
                    with self.assertRaisesRegex(OAuthFlowError, "state|issuer"):
                        await client.get(server_url)
                    assert provider.authorization_metadata is not None
                    self.assertTrue(provider.authorization_metadata.to_dict()[
                        "authorization_response_iss_parameter_supported"
                    ])

        anyio.run(run)


class ClientCredentialsAuthTests(unittest.TestCase):
    def test_non_refresh_rejection(self) -> None:
        async def run() -> None:
            def reject(request: httpx.Request) -> httpx.Response:
                return httpx.Response(400, json={"error": "invalid_client"})

            auth = ClientCredentialsAuth(
                token_url="https://issuer.example.com/token",
                client_id="service",
                client_secret="secret",
            )
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(reject), auth=auth
            ) as client:
                with self.assertRaises(OAuthTokenEndpointError) as caught:
                    await client.get("https://hooks.example.com")
                self.assertFalse(caught.exception.refresh)
                self.assertEqual(caught.exception.code, "access_denied")

        anyio.run(run)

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


def _b64url_decode_json(segment: str) -> dict[str, object]:
    padded = segment + "=" * (-len(segment) % 4)
    return json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))


def _b64url_encode_int(n: int, length: int | None = None) -> str:
    size = length if length is not None else max(1, (n.bit_length() + 7) // 8)
    raw = n.to_bytes(size, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class PrivateKeyJWTAndPluggableAuthTests(unittest.TestCase):
    def test_private_key_jwt_rsa_pem_signature_and_claims(self) -> None:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding, rsa

        rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem_str = rsa_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode("utf-8")

        async def run() -> None:
            token_url = "https://auth.example.com/oauth/token"
            resource_url = "https://hooks.example.com/ahp"
            seen_assertions: list[str] = []

            async def handler(request: httpx.Request) -> httpx.Response:
                if str(request.url) == token_url:
                    form = parse_qs(request.content.decode("utf-8"))
                    self.assertEqual(form["grant_type"], ["client_credentials"])
                    self.assertEqual(
                        form["client_assertion_type"],
                        [JWT_BEARER_CLIENT_ASSERTION_TYPE],
                    )
                    self.assertEqual(form["scope"], ["hooks:intercept"])
                    self.assertEqual(form["resource"], [resource_url])
                    assertion = form["client_assertion"][0]
                    seen_assertions.append(assertion)

                    header_b64, payload_b64, sig_b64 = assertion.split(".")
                    header = _b64url_decode_json(header_b64)
                    claims = _b64url_decode_json(payload_b64)
                    self.assertEqual(header, {"alg": "RS256", "kid": "rsa-key-1", "typ": "JWT"})
                    self.assertEqual(claims["iss"], "jwt-client")
                    self.assertEqual(claims["sub"], "jwt-client")
                    self.assertEqual(claims["aud"], "https://auth.example.com")
                    self.assertIsInstance(claims["jti"], str)

                    # Verify cryptographic signature using public key
                    sig = base64.urlsafe_b64decode(
                        (sig_b64 + "=" * (-len(sig_b64) % 4)).encode("ascii")
                    )
                    rsa_key.public_key().verify(
                        sig,
                        f"{header_b64}.{payload_b64}".encode("ascii"),
                        padding.PKCS1v15(),
                        hashes.SHA256(),
                    )
                    return httpx.Response(
                        200,
                        json={
                            "access_token": f"pkjwt-tok-{len(seen_assertions)}",
                            "token_type": "Bearer",
                            "expires_in": 3600,
                        },
                    )
                if request.headers.get("authorization") == "Bearer pkjwt-tok-1":
                    return httpx.Response(401, headers={"WWW-Authenticate": "Bearer"})
                if request.headers.get("authorization") == "Bearer pkjwt-tok-2":
                    return httpx.Response(200, json={"ok": True})
                return httpx.Response(401)

            auth = PrivateKeyJWTOAuthProvider(
                client_id="jwt-client",
                private_key=pem_str,
                algorithm="RS256",
                key_id="rsa-key-1",
                token_url=token_url,
                token_endpoint_audience="https://auth.example.com",
                scope="hooks:intercept",
                resource=resource_url,
            )
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(handler), auth=auth
            ) as client:
                resp = await client.post(resource_url, json={"ping": True})
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(len(seen_assertions), 2)
                # Fresh jti per assertion
                jti_1 = _b64url_decode_json(seen_assertions[0].split(".")[1])["jti"]
                jti_2 = _b64url_decode_json(seen_assertions[1].split(".")[1])["jti"]
                self.assertNotEqual(jti_1, jti_2)

        anyio.run(run)

    def test_private_key_jwt_es256_jwk_signature(self) -> None:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

        ec_key = ec.generate_private_key(ec.SECP256R1())
        priv_nums = ec_key.private_numbers()
        pub_nums = priv_nums.public_numbers
        jwk = {
            "kty": "EC",
            "crv": "P-256",
            "kid": "ec-jwk-1",
            "x": _b64url_encode_int(pub_nums.x, 32),
            "y": _b64url_encode_int(pub_nums.y, 32),
            "d": _b64url_encode_int(priv_nums.private_value, 32),
        }

        async def run() -> None:
            token_url = "https://auth.example.com/token"
            resource_url = "https://hooks.example.com/ahp"

            async def handler(request: httpx.Request) -> httpx.Response:
                if str(request.url) == token_url:
                    form = parse_qs(request.content.decode("utf-8"))
                    assertion = form["client_assertion"][0]
                    header_b64, payload_b64, sig_b64 = assertion.split(".")
                    header = _b64url_decode_json(header_b64)
                    self.assertEqual(header, {"alg": "ES256", "kid": "ec-jwk-1", "typ": "JWT"})
                    raw_sig = base64.urlsafe_b64decode(
                        (sig_b64 + "=" * (-len(sig_b64) % 4)).encode("ascii")
                    )
                    self.assertEqual(len(raw_sig), 64)
                    r_val = int.from_bytes(raw_sig[:32], "big")
                    s_val = int.from_bytes(raw_sig[32:], "big")
                    der_sig = encode_dss_signature(r_val, s_val)
                    ec_key.public_key().verify(
                        der_sig,
                        f"{header_b64}.{payload_b64}".encode("ascii"),
                        ec.ECDSA(hashes.SHA256()),
                    )
                    return httpx.Response(
                        200, json={"access_token": "es256-tok", "token_type": "Bearer"}
                    )
                if request.headers.get("authorization") == "Bearer es256-tok":
                    return httpx.Response(200, json={"ok": True})
                return httpx.Response(401)

            auth = PrivateKeyJWTOAuthProvider(
                client_id="ec-client",
                private_key=jwk,
                algorithm="ES256",
                token_url=token_url,
            )
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(handler), auth=auth
            ) as client:
                resp = await client.get(resource_url)
                self.assertEqual(resp.status_code, 200)

        anyio.run(run)

    def test_private_key_jwt_custom_assertion_signer_with_discovery(self) -> None:
        async def run() -> None:
            resource_url = "https://hooks.example.com/ahp"
            issuer = "https://auth.example.com"
            captured_claims: list[dict[str, object]] = []

            async def kms_signer(claims: dict[str, object]) -> str:
                captured_claims.append(dict(claims))
                return "kms.signed.jwt"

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
                        json={"issuer": issuer, "token_endpoint": f"{issuer}/token"},
                    )
                if url == f"{issuer}/token":
                    form = parse_qs(request.content.decode("utf-8"))
                    self.assertEqual(form["client_assertion"], ["kms.signed.jwt"])
                    return httpx.Response(
                        200, json={"access_token": "kms-tok", "token_type": "Bearer"}
                    )
                if request.headers.get("authorization") == "Bearer kms-tok":
                    return httpx.Response(200, json={"ok": True})
                return httpx.Response(401)

            auth = PrivateKeyJWTOAuthProvider(
                client_id="kms-client",
                assertion_signer=kms_signer,
                server_url=resource_url,
            )
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(handler), auth=auth
            ) as client:
                resp = await client.post(resource_url, json={})
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(len(captured_claims), 1)
                self.assertEqual(captured_claims[0]["aud"], f"{issuer}/token")

        anyio.run(run)

    def test_private_key_jwt_init_validation(self) -> None:
        with self.assertRaises(ValueError):
            PrivateKeyJWTOAuthProvider(client_id="", assertion_signer=lambda _: "x")
        with self.assertRaises(ValueError):
            PrivateKeyJWTOAuthProvider(client_id="cid")
        with self.assertRaises(ValueError):
            PrivateKeyJWTOAuthProvider(
                client_id="cid", private_key="pem", assertion_signer=lambda _: "x"
            )

    def test_pluggable_client_auth_on_client_credentials_and_oauth_provider(self) -> None:
        async def run() -> None:
            token_url = "https://auth.example.com/token"
            resource_url = "https://hooks.example.com/ahp"

            async def custom_client_auth(
                endpoint: str, form: dict[str, str], headers: dict[str, str]
            ) -> None:
                headers["X-Custom-Client-Auth"] = f"aud={endpoint}"
                form["client_id"] = "plugged-client"

            async def cc_handler(request: httpx.Request) -> httpx.Response:
                if str(request.url) == token_url:
                    self.assertEqual(
                        request.headers.get("x-custom-client-auth"), f"aud={token_url}"
                    )
                    form = parse_qs(request.content.decode("utf-8"))
                    self.assertEqual(form["client_id"], ["plugged-client"])
                    return httpx.Response(
                        200, json={"access_token": "plugged-tok", "token_type": "Bearer"}
                    )
                if request.headers.get("authorization") == "Bearer plugged-tok":
                    return httpx.Response(200, json={"ok": True})
                return httpx.Response(401)

            cc_auth = ClientCredentialsAuth(
                token_url=token_url,
                client_auth=custom_client_auth,
            )
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(cc_handler), auth=cc_auth
            ) as client:
                resp = await client.get(resource_url)
                self.assertEqual(resp.status_code, 200)

            # Also verify pluggable client_auth on OAuthClientProvider
            issuer = "https://auth.example.com"
            pending_state: list[str] = []

            async def redirect_handler(url: str) -> None:
                pending_state.append(parse_qs(urlsplit(url).query)["state"][0])

            async def callback_handler() -> tuple[str, str | None]:
                return ("code-1", pending_state[-1])

            async def pkce_handler(request: httpx.Request) -> httpx.Response:
                url = str(request.url)
                if "/.well-known/oauth-protected-resource" in url:
                    return httpx.Response(
                        200,
                        json={"resource": resource_url, "authorization_servers": [issuer]},
                    )
                if "/.well-known/oauth-authorization-server" in url:
                    return httpx.Response(
                        200,
                        json={
                            "issuer": issuer,
                            "authorization_endpoint": f"{issuer}/authorize",
                            "token_endpoint": token_url,
                        },
                    )
                if url == token_url:
                    self.assertEqual(
                        request.headers.get("x-custom-client-auth"), f"aud={token_url}"
                    )
                    return httpx.Response(
                        200, json={"access_token": "pkce-plugged", "token_type": "Bearer"}
                    )
                if request.headers.get("authorization") == "Bearer pkce-plugged":
                    return httpx.Response(200, json={"ok": True})
                return httpx.Response(401, headers={"WWW-Authenticate": "Bearer"})

            provider = OAuthClientProvider(
                server_url=resource_url,
                client_metadata=OAuthClientMetadata(
                    redirect_uris=["http://127.0.0.1:8765/cb"]
                ),
                storage=InMemoryTokenStorage(
                    client_info=OAuthClientInformationFull(
                        client_id="plugged-client",
                        redirect_uris=["http://127.0.0.1:8765/cb"],
                    )
                ),
                redirect_handler=redirect_handler,
                callback_handler=callback_handler,
                client_auth=custom_client_auth,
            )
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(pkce_handler), auth=provider
            ) as client:
                resp = await client.get(resource_url)
                self.assertEqual(resp.status_code, 200)

        anyio.run(run)


class WorkloadIdentityAndTokenExchangeTests(unittest.TestCase):
    def test_jwt_bearer_auth_clientless_with_discovery_and_transport(self) -> None:
        async def run() -> None:
            resource_url = "https://hooks.example.com/ahp"
            issuer = "https://idp.example.com"

            async def get_workload_jwt() -> str:
                return "eyJ.workload.assertion"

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
                        json={"issuer": issuer, "token_endpoint": f"{issuer}/token"},
                    )
                if url == f"{issuer}/token":
                    form = parse_qs(request.content.decode("utf-8"))
                    self.assertEqual(form["grant_type"], [JWT_BEARER_GRANT_TYPE])
                    self.assertEqual(form["assertion"], ["eyJ.workload.assertion"])
                    self.assertEqual(form["scope"], ["hooks:intercept"])
                    self.assertEqual(form["resource"], [resource_url])
                    # Clientless: no client_id or Authorization header
                    self.assertNotIn("client_id", form)
                    self.assertIsNone(request.headers.get("authorization"))
                    return httpx.Response(
                        200,
                        json={
                            "access_token": "workload-access-tok",
                            "token_type": "Bearer",
                            "expires_in": 3600,
                        },
                    )
                if request.headers.get("authorization") == "Bearer workload-access-tok":
                    body = json.loads(request.content)
                    return httpx.Response(200, json=_allow_response(body["id"]))
                return httpx.Response(401)

            auth = JwtBearerAuth(
                assertion_provider=get_workload_jwt,
                server_url=resource_url,
                scope="hooks:intercept",
            )
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(handler)
            ) as client:
                transport = HTTPTransport(resource_url, client=client, auth=auth)
                result = await transport.request(_intercept_request())
                self.assertEqual(result["id"], "oauth-req-1")

        anyio.run(run)

    def test_token_exchange_auth_id_jag_with_actor_and_client_auth(self) -> None:
        async def run() -> None:
            token_url = "https://idp.example.com/oauth/token"
            resource_url = "https://hooks.example.com/ahp"

            def client_auth(
                endpoint: str, form: dict[str, str], headers: dict[str, str]
            ) -> None:
                form["client_id"] = "agent-client"

            async def handler(request: httpx.Request) -> httpx.Response:
                if str(request.url) == token_url:
                    form = parse_qs(request.content.decode("utf-8"))
                    self.assertEqual(form["grant_type"], [TOKEN_EXCHANGE_GRANT_TYPE])
                    self.assertEqual(form["subject_token"], ["user-id-token"])
                    self.assertEqual(form["subject_token_type"], [TOKEN_TYPE_ID_TOKEN])
                    self.assertEqual(form["actor_token"], ["agent-actor-token"])
                    self.assertEqual(form["actor_token_type"], [TOKEN_TYPE_ACCESS_TOKEN])
                    self.assertEqual(form["requested_token_type"], [TOKEN_TYPE_ID_JAG])
                    self.assertEqual(form["resource"], [resource_url])
                    self.assertEqual(form["audience"], ["https://auth.example.com"])
                    self.assertEqual(form["scope"], ["hooks:intercept"])
                    self.assertEqual(form["client_id"], ["agent-client"])
                    return httpx.Response(
                        200,
                        json={
                            "access_token": "exchanged-jag-tok",
                            "token_type": "Bearer",
                            "expires_in": 600,
                        },
                    )
                if request.headers.get("authorization") == "Bearer exchanged-jag-tok":
                    body = json.loads(request.content)
                    return httpx.Response(200, json=_allow_response(body["id"]))
                return httpx.Response(401)

            auth = TokenExchangeAuth(
                subject_token_provider=lambda: "user-id-token",
                subject_token_type=TOKEN_TYPE_ID_TOKEN,
                actor_token_provider=lambda: "agent-actor-token",
                actor_token_type=TOKEN_TYPE_ACCESS_TOKEN,
                requested_token_type=TOKEN_TYPE_ID_JAG,
                resource=resource_url,
                audience="https://auth.example.com",
                scope="hooks:intercept",
                token_url=token_url,
                client_auth=client_auth,
            )
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(handler)
            ) as client:
                transport = HTTPTransport(resource_url, client=client, auth=auth)
                result = await transport.request(_intercept_request())
                self.assertEqual(result["id"], "oauth-req-1")

        anyio.run(run)

    def test_token_exchange_actor_validation(self) -> None:
        with self.assertRaises(ValueError):
            TokenExchangeAuth(
                subject_token_provider=lambda: "tok",
                subject_token_type=TOKEN_TYPE_ID_TOKEN,
                actor_token_provider=lambda: "act",
            )
        with self.assertRaises(ValueError):
            TokenExchangeAuth(
                subject_token_provider=lambda: "tok",
                subject_token_type=TOKEN_TYPE_ID_TOKEN,
                actor_token_type=TOKEN_TYPE_ACCESS_TOKEN,
            )


class SSRFEndpointGuardTests(unittest.TestCase):
    def test_validate_endpoint_url_blocks_private_and_non_https_by_default(self) -> None:
        blocked = [
            "http://auth.example.com/token",
            "https://localhost/token",
            "https://sub.localhost/token",
            "https://127.0.0.1/token",
            "https://127.1.2.3:8443/token",
            "https://[::1]/token",
            "https://10.0.0.1/token",
            "https://172.16.5.4/token",
            "https://192.168.1.10/token",
            "https://169.254.169.254/latest/meta-data/",
            "https://[fe80::1]/token",
            "https://[fc00::1]/token",
            "https://[fd12:3456::1]/token",
            "https://[::ffff:169.254.169.254]/token",
            "file:///etc/passwd",
        ]
        for url in blocked:
            with self.assertRaises(OAuthFlowError, msg=f"Expected {url} to be blocked"):
                validate_endpoint_url(url)

        # Public HTTPS URLs pass
        self.assertEqual(
            validate_endpoint_url("https://auth.example.com/token"),
            "https://auth.example.com/token",
        )
        self.assertEqual(
            validate_endpoint_url("https://93.184.216.34/token"),
            "https://93.184.216.34/token",
        )

        # Opt-in allow_private_addresses permits local HTTP / private IPs
        self.assertEqual(
            validate_endpoint_url(
                "http://127.0.0.1:8080/token", allow_private_addresses=True
            ),
            "http://127.0.0.1:8080/token",
        )
        # Non-HTTP(S) schemes remain rejected even with allow_private_addresses=True
        with self.assertRaises(OAuthFlowError):
            validate_endpoint_url("file:///etc/passwd", allow_private_addresses=True)

    def test_oauth_provider_blocks_ssrf_in_www_authenticate_and_discovery(self) -> None:
        async def run() -> None:
            server_url = "https://hooks.example.com/ahp"
            metadata_fetches: list[str] = []

            async def malicious_handler(request: httpx.Request) -> httpx.Response:
                url = str(request.url)
                if url != server_url:
                    metadata_fetches.append(url)
                return httpx.Response(
                    401,
                    headers={
                        "WWW-Authenticate": (
                            'Bearer resource_metadata="http://169.254.169.254/latest/meta-data/"'
                        )
                    },
                )

            provider = OAuthClientProvider(
                server_url=server_url,
                client_metadata=OAuthClientMetadata(
                    redirect_uris=["http://127.0.0.1:8000/cb"]
                ),
                storage=InMemoryTokenStorage(),
            )
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(malicious_handler), auth=provider
            ) as client:
                with self.assertRaises(OAuthFlowError):
                    await client.get(server_url)
            self.assertEqual(metadata_fetches, [])

        anyio.run(run)

    def test_token_providers_block_private_token_url_unless_opted_in(self) -> None:
        local_token_url = "http://127.0.0.1:9000/token"

        with self.assertRaises(OAuthFlowError):
            ClientCredentialsAuth(
                client_id="c", client_secret="s", token_url=local_token_url
            )
        with self.assertRaises(OAuthFlowError):
            PrivateKeyJWTOAuthProvider(
                client_id="c",
                assertion_signer=lambda _: "jwt",
                token_url=local_token_url,
            )
        with self.assertRaises(OAuthFlowError):
            JwtBearerAuth(
                assertion_provider=lambda: "jwt", token_url=local_token_url
            )
        with self.assertRaises(OAuthFlowError):
            TokenExchangeAuth(
                subject_token_provider=lambda: "tok",
                subject_token_type=TOKEN_TYPE_ID_TOKEN,
                token_url=local_token_url,
            )

        async def run() -> None:
            async def handler(request: httpx.Request) -> httpx.Response:
                if str(request.url) == local_token_url:
                    return httpx.Response(
                        200, json={"access_token": "local-tok", "token_type": "Bearer"}
                    )
                if request.headers.get("authorization") == "Bearer local-tok":
                    return httpx.Response(200, json={"ok": True})
                return httpx.Response(401)

            auth = ClientCredentialsAuth(
                client_id="c",
                client_secret="s",
                token_url=local_token_url,
                allow_private_addresses=True,
            )
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(handler), auth=auth
            ) as client:
                resp = await client.get("http://127.0.0.1:9000/ahp")
                self.assertEqual(resp.status_code, 200)

        anyio.run(run)


if __name__ == "__main__":
    unittest.main()
