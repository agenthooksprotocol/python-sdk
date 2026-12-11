# Authentication

Agent Hooks Protocol (AHP) HTTP transports support two authentication surfaces:

1. **Direct `httpx.Auth` (recommended for OAuth 2.1 and custom flows)** — pass any `httpx.Auth` instance to `Hooks(..., auth=...)`, `HTTPTransport(..., auth=...)`, or `AuthenticatedHTTPTransport(..., auth=...)`.
2. **Registration-driven Bearer bindings** — `Hooks` resolves portable `bearer` (`tokenEnv` / `tokenRef`) bindings via `EnvironmentAuthProvider` (or a custom `AuthProvider`), with explicit `Authorization` headers taking precedence.

Install the optional HTTP/OAuth dependency (`httpx>=0.28,<1`):

```bash
pip install "agenthooksprotocol[oauth]"
```

## MCP-Aligned OAuth 2.1 Client

`agenthooksprotocol.oauth` mirrors the MCP 2025-11-25 specification and the official `mcp` Python SDK structurally, with zero dependency on `mcp`:

- **`OAuthClientProvider(httpx.Auth)`**: interactive Authorization Code + PKCE (`S256`) flow with RFC 9728 Protected Resource Metadata discovery, RFC 8414 / OIDC Authorization Server discovery, pre-registered / CIMD / RFC 7591 DCR client selection, RFC 8707 `resource` indicators, automatic refresh token renewal, and `403 insufficient_scope` step-up. Loopback redirects allow `127.0.0.1`, `[::1]`, and `localhost`.
- **`TokenStorage` / `InMemoryTokenStorage`**: async token and client-registration storage protocol (`get_tokens`, `set_tokens`, `get_client_info`, `set_client_info`).
- **`ClientCredentialsAuth(httpx.Auth)`**: unattended `client_credentials` flow with optional PRM/AS discovery and `client_secret_basic` or `client_secret_post` authentication.
- **`BearerAuth(httpx.Auth)`**: static Bearer token authentication (also importable from `agenthooksprotocol.auth`).

Because AHP accepts any `httpx.Auth` directly, a harness already using `mcp.client.auth.OAuthClientProvider` can pass it straight into `Hooks(..., auth=mcp_oauth)` or `HTTPTransport(..., auth=mcp_oauth)` with no adapter.

### Authorization Code + PKCE Example

```python
from agenthooksprotocol import Hooks
from agenthooksprotocol.oauth import (
    AuthorizationCodeResult,
    InMemoryTokenStorage,
    OAuthClientMetadata,
    OAuthClientProvider,
)

oauth = OAuthClientProvider(
    server_url="https://hooks.example.com/ahp",
    client_metadata=OAuthClientMetadata(
        redirect_uris=["http://127.0.0.1:8765/callback"],
        client_name="my-agent-harness",
    ),
    storage=InMemoryTokenStorage(),
    redirect_handler=open_browser,      # async (url: str) -> None
    callback_handler=await_callback,    # async () -> AuthorizationCodeResult | tuple[str, str | None]
)

# Pass directly to Hooks or HTTPTransport:
# hooks = Hooks(config, ..., auth=oauth)
```

### Client Credentials Example

```python
from agenthooksprotocol.oauth import ClientCredentialsAuth

auth = ClientCredentialsAuth(
    token_url="https://auth.example.com/oauth/token",
    client_id="harness-service",
    client_secret="...",
    scope="hooks:intercept",
    resource="https://hooks.example.com/ahp",
)

# hooks = Hooks(config, ..., auth=auth)
```

## Server-Side ASGI OAuth Helpers

`agenthooksprotocol.server.auth` (re-exported from `agenthooksprotocol.server` and `agenthooksprotocol.oauth`) provides dependency-free ASGI helpers for protecting AHP hook servers:

- **`AccessToken`**: verified token metadata (`token`, `client_id`, `scopes`, `expires_at`, `resource`).
- **`TokenVerifier`**: async protocol (`verify_token(token: str) -> AccessToken | None`).
- **`ProtectedResourceMetadata`** + **`protected_resource_metadata_app(metadata)`**: ASGI app serving `/.well-known/oauth-protected-resource` with CORS headers (`GET` and `OPTIONS`).
- **`BearerAuthMiddleware`**: ASGI middleware wrapping an AHP ASGI app (`agenthooksprotocol.server.asgi.App`), validating Bearer tokens, expiry, `expected_resource`, and `required_scopes`, and returning RFC 6750 / RFC 9728 `401` / `403` `WWW-Authenticate` challenges on failure.
- **`format_www_authenticate(...)`**: formats compliant `Bearer` challenge headers.

```python
from agenthooksprotocol.server import (
    AccessToken,
    BearerAuthMiddleware,
    ProtectedResourceMetadata,
    asgi,
    protected_resource_metadata_app,
)

prm_app = protected_resource_metadata_app(
    ProtectedResourceMetadata(
        resource="https://hooks.example.com/ahp",
        authorization_servers=["https://auth.example.com"],
        scopes_supported=["hooks:intercept"],
    )
)

protected_hooks_app = BearerAuthMiddleware(
    asgi.App(handlers),
    token_verifier=my_verifier,
    required_scopes=("hooks:intercept",),
    resource_metadata_url="https://hooks.example.com/.well-known/oauth-protected-resource",
    expected_resource="https://hooks.example.com/ahp",
)
```

## Running Tests

```bash
PYTHONPATH=src:tests uv run --locked --all-extras python -m unittest tests/test_oauth.py tests/test_server_auth.py
```
