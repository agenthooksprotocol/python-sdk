"""Server-side ASGI OAuth 2.1 helpers tests (RFC 9728 / RFC 6750)."""

from __future__ import annotations

import time
import unittest
from urllib.parse import parse_qs, urlsplit

import anyio
import httpx

from agenthooksprotocol import effect
from agenthooksprotocol.oauth import (
    InMemoryTokenStorage,
    OAuthClientInformationFull,
    OAuthClientMetadata,
    OAuthClientProvider,
    parse_www_authenticate,
)
from agenthooksprotocol.server import (
    AccessToken,
    BearerAuthMiddleware,
    ProtectedResourceMetadata,
    TokenVerifier,
    asgi,
    format_www_authenticate,
    hooks,
    protected_resource_metadata_app,
)
from test_interop import request as _wire_request


class StaticVerifier:
    def __init__(self, tokens: dict[str, AccessToken]) -> None:
        self._tokens = tokens

    async def verify_token(self, token: str) -> AccessToken | None:
        return self._tokens.get(token)


class ServerAuthTests(unittest.TestCase):
    def test_protected_resource_metadata_app_get_options_and_405(self) -> None:
        async def run() -> None:
            metadata = ProtectedResourceMetadata(
                resource="https://hooks.example.com/ahp",
                authorization_servers=["https://auth.example.com"],
                scopes_supported=["hooks:read", "hooks:write"],
                bearer_methods_supported=["header"],
                resource_name="AHP Hook Server",
            )
            app = protected_resource_metadata_app(metadata)
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(
                transport=transport, base_url="https://hooks.example.com"
            ) as client:
                # GET returns RFC 9728 metadata + CORS header
                r_get = await client.get("/.well-known/oauth-protected-resource")
                self.assertEqual(r_get.status_code, 200)
                self.assertEqual(r_get.headers.get("access-control-allow-origin"), "*")
                self.assertEqual(r_get.json()["resource"], "https://hooks.example.com/ahp")
                self.assertEqual(
                    r_get.json()["authorization_servers"], ["https://auth.example.com"]
                )
                self.assertEqual(
                    r_get.json()["scopes_supported"], ["hooks:read", "hooks:write"]
                )

                # OPTIONS preflight returns 204 + CORS headers
                r_opt = await client.options("/.well-known/oauth-protected-resource")
                self.assertEqual(r_opt.status_code, 204)
                self.assertEqual(r_opt.headers.get("access-control-allow-origin"), "*")
                self.assertIn("GET", r_opt.headers.get("access-control-allow-methods", ""))

                # POST returns 405
                r_post = await client.post("/.well-known/oauth-protected-resource")
                self.assertEqual(r_post.status_code, 405)

        anyio.run(run)

    def test_bearer_auth_middleware_valid_missing_expired_resource_and_scope(self) -> None:
        async def run() -> None:
            seen_auth: list[AccessToken] = []

            async def inner_app(scope, receive, send) -> None:
                seen_auth.append(scope["auth"])
                await send(
                    {
                        "type": "http.response.start",
                        "status": 200,
                        "headers": [(b"content-type", b"application/json")],
                    }
                )
                await send({"type": "http.response.body", "body": b'{"ok":true}'})

            now = int(time.time())
            verifier = StaticVerifier(
                {
                    "valid-tok": AccessToken(
                        token="valid-tok",
                        client_id="client-1",
                        scopes=["hooks:read", "hooks:write"],
                        expires_at=now + 3600,
                        resource="https://hooks.example.com/ahp",
                    ),
                    "expired-tok": AccessToken(
                        token="expired-tok",
                        client_id="client-1",
                        scopes=["hooks:read", "hooks:write"],
                        expires_at=now - 10,
                        resource="https://hooks.example.com/ahp",
                    ),
                    "wrong-resource-tok": AccessToken(
                        token="wrong-resource-tok",
                        client_id="client-1",
                        scopes=["hooks:read", "hooks:write"],
                        expires_at=now + 3600,
                        resource="https://other.example.com/ahp",
                    ),
                    "narrow-scope-tok": AccessToken(
                        token="narrow-scope-tok",
                        client_id="client-1",
                        scopes=["hooks:read"],
                        expires_at=now + 3600,
                        resource="https://hooks.example.com/ahp",
                    ),
                }
            )
            self.assertIsInstance(verifier, TokenVerifier)

            prm_url = "https://hooks.example.com/.well-known/oauth-protected-resource"
            middleware = BearerAuthMiddleware(
                inner_app,
                token_verifier=verifier,
                required_scopes=("hooks:read", "hooks:write"),
                resource_metadata_url=prm_url,
                expected_resource="https://hooks.example.com/ahp",
            )

            transport = httpx.ASGITransport(app=middleware)
            async with httpx.AsyncClient(
                transport=transport, base_url="https://hooks.example.com"
            ) as client:
                # 1. Missing Authorization -> 401
                r_missing = await client.post("/ahp", json={})
                self.assertEqual(r_missing.status_code, 401)
                params = parse_www_authenticate(r_missing.headers["www-authenticate"])
                self.assertEqual(params["resource_metadata"], prm_url)

                # 2. Unknown token -> 401
                r_unknown = await client.post(
                    "/ahp", headers={"Authorization": "Bearer unknown"}, json={}
                )
                self.assertEqual(r_unknown.status_code, 401)
                self.assertEqual(
                    parse_www_authenticate(r_unknown.headers["www-authenticate"])["error"],
                    "invalid_token",
                )

                # 3. Expired token -> 401
                r_expired = await client.post(
                    "/ahp", headers={"Authorization": "Bearer expired-tok"}, json={}
                )
                self.assertEqual(r_expired.status_code, 401)
                self.assertEqual(
                    parse_www_authenticate(r_expired.headers["www-authenticate"])["error"],
                    "invalid_token",
                )

                # 4. Wrong resource -> 401
                r_wrong_res = await client.post(
                    "/ahp",
                    headers={"Authorization": "Bearer wrong-resource-tok"},
                    json={},
                )
                self.assertEqual(r_wrong_res.status_code, 401)

                # 5. Missing required scope -> 403 insufficient_scope
                r_scope = await client.post(
                    "/ahp",
                    headers={"Authorization": "Bearer narrow-scope-tok"},
                    json={},
                )
                self.assertEqual(r_scope.status_code, 403)
                scope_params = parse_www_authenticate(r_scope.headers["www-authenticate"])
                self.assertEqual(scope_params["error"], "insufficient_scope")
                self.assertEqual(scope_params["scope"], "hooks:read hooks:write")
                self.assertEqual(scope_params["resource_metadata"], prm_url)

                # 6. Valid token -> 200 and scope["auth"] populated
                r_ok = await client.post(
                    "/ahp", headers={"Authorization": "Bearer valid-tok"}, json={}
                )
                self.assertEqual(r_ok.status_code, 200)
                self.assertEqual(len(seen_auth), 1)
                self.assertEqual(seen_auth[0].client_id, "client-1")

        anyio.run(run)

    def test_end_to_end_client_and_asgi_server_with_bearer_middleware(self) -> None:
        async def run() -> None:
            resource_url = "https://hooks.example.com/ahp"
            prm_url = "https://hooks.example.com/.well-known/oauth-protected-resource"
            issuer = "https://hooks.example.com"

            async def allow_tool(ctx: hooks.ToolBeforeContext) -> hooks.ToolBeforeReply:
                return hooks.ToolBeforeReply(effects=(effect.Allow(),))

            ahp_app = asgi.App(
                hooks.Handlers(
                    intercept=hooks.InterceptHandlers(tool_before=allow_tool)
                )
            )
            prm_app = protected_resource_metadata_app(
                ProtectedResourceMetadata(
                    resource=resource_url,
                    authorization_servers=[issuer],
                    scopes_supported=["hooks:intercept"],
                )
            )
            verifier = StaticVerifier(
                {
                    "e2e-token": AccessToken(
                        token="e2e-token",
                        client_id="e2e-client",
                        scopes=["hooks:intercept"],
                        expires_at=int(time.time()) + 3600,
                        resource=resource_url,
                    )
                }
            )
            protected_ahp = BearerAuthMiddleware(
                ahp_app,
                token_verifier=verifier,
                required_scopes=("hooks:intercept",),
                resource_metadata_url=prm_url,
                expected_resource=resource_url,
            )

            async def router(scope, receive, send) -> None:
                path = scope["path"]
                if path == "/.well-known/oauth-protected-resource":
                    await prm_app(scope, receive, send)
                    return
                if path == "/.well-known/oauth-authorization-server":
                    body = (
                        b'{"issuer":"https://hooks.example.com",'
                        b'"authorization_endpoint":"https://hooks.example.com/authorize",'
                        b'"token_endpoint":"https://hooks.example.com/token",'
                        b'"code_challenge_methods_supported":["S256"]}'
                    )
                    await send(
                        {
                            "type": "http.response.start",
                            "status": 200,
                            "headers": [(b"content-type", b"application/json")],
                        }
                    )
                    await send({"type": "http.response.body", "body": body})
                    return
                if path == "/token":
                    # Drain body
                    while True:
                        ev = await receive()
                        if not ev.get("more_body", False):
                            break
                    body = (
                        b'{"access_token":"e2e-token","token_type":"Bearer",'
                        b'"expires_in":3600,"scope":"hooks:intercept"}'
                    )
                    await send(
                        {
                            "type": "http.response.start",
                            "status": 200,
                            "headers": [(b"content-type", b"application/json")],
                        }
                    )
                    await send({"type": "http.response.body", "body": body})
                    return
                await protected_ahp(scope, receive, send)

            pending_state: list[str] = []

            async def redirect_handler(url: str) -> None:
                pending_state.append(parse_qs(urlsplit(url).query)["state"][0])

            async def callback_handler() -> tuple[str, str | None]:
                return ("e2e-code", pending_state[-1])

            provider = OAuthClientProvider(
                server_url=resource_url,
                client_metadata=OAuthClientMetadata(
                    redirect_uris=["http://127.0.0.1:8080/cb"]
                ),
                storage=InMemoryTokenStorage(
                    client_info=OAuthClientInformationFull(
                        client_id="e2e-client",
                        redirect_uris=["http://127.0.0.1:8080/cb"],
                    )
                ),
                redirect_handler=redirect_handler,
                callback_handler=callback_handler,
            )

            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=router), auth=provider
            ) as client:
                req_payload = _wire_request()
                req_payload["id"] = req_payload["params"]["event"]["id"] = "e2e-1"
                resp = await client.post(resource_url, json=req_payload)
                self.assertEqual(resp.status_code, 200)
                body = resp.json()
                self.assertEqual(body["id"], "e2e-1")
                self.assertEqual(
                    body["result"]["effects"],
                    [{"type": "allow"}],
                )

        anyio.run(run)

    def test_format_www_authenticate(self) -> None:
        self.assertEqual(format_www_authenticate(), "Bearer")
        header = format_www_authenticate(
            error="insufficient_scope",
            error_description='Need "write" scope',
            resource_metadata_url="https://hooks.example.com/.well-known/oauth-protected-resource",
            scope="hooks:write",
        )
        parsed = parse_www_authenticate(header)
        self.assertEqual(parsed["error"], "insufficient_scope")
        self.assertEqual(parsed["error_description"], 'Need "write" scope')
        self.assertEqual(
            parsed["resource_metadata"],
            "https://hooks.example.com/.well-known/oauth-protected-resource",
        )
        self.assertEqual(parsed["scope"], "hooks:write")


if __name__ == "__main__":
    unittest.main()
