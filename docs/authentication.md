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

- **`OAuthClientProvider(httpx.Auth)`**: interactive Authorization Code + PKCE (`S256`) flow with RFC 9728 Protected Resource Metadata discovery, RFC 8414 / OIDC Authorization Server discovery, pre-registered / CIMD / RFC 7591 DCR client selection, RFC 8707 `resource` indicators, automatic refresh token renewal, pluggable `client_auth`, and `403 insufficient_scope` step-up. Loopback redirects allow `127.0.0.1`, `[::1]`, and `localhost`.
- **`TokenStorage` / `InMemoryTokenStorage`**: async token and client-registration storage protocol (`get_tokens`, `set_tokens`, `get_client_info`, `set_client_info`).
- **`ClientCredentialsAuth(httpx.Auth)`**: unattended `client_credentials` flow with optional PRM/AS discovery, `client_secret_basic` / `client_secret_post`, or a pluggable `client_auth` callback.
- **`PrivateKeyJWTOAuthProvider(httpx.Auth)`**: RFC 7523 `private_key_jwt` `client_credentials` flow supporting PEM/JWK keys (`RS256`, `RS384`, `RS512`, `ES256`, `ES384` when `cryptography` is installed) or a custom sync/async `assertion_signer` (e.g. KMS/HSM).
- **`JwtBearerAuth(httpx.Auth)`**: RFC 7523 `urn:ietf:params:oauth:grant-type:jwt-bearer` flow for clientless workload identity or ID-JAG assertions, with optional `client_auth`.
- **`TokenExchangeAuth(httpx.Auth)`**: RFC 8693 `urn:ietf:params:oauth:grant-type:token-exchange` flow for delegation, impersonation, and Enterprise-Managed Authorization (ID-JAG), with optional actor tokens and `client_auth`.
- **`BearerAuth(httpx.Auth)`**: static Bearer token authentication (also importable from `agenthooksprotocol.auth`).
- **SSRF / private-address guard (`validate_endpoint_url`)**: enabled by default on all OAuth providers (`allow_private_addresses=False`), blocking non-HTTPS URLs, loopback (`localhost`, `127.0.0.0/8`, `::1`), RFC 1918 private ranges, link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`), and IPv6 ULA (`fc00::/7`) on discovered metadata, registration, authorization, and token endpoints. Pass `allow_private_addresses=True` for local development.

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

Use the exact audience as `server_url`. The SDK removes only the fragment from the `resource` sent during authorization, exchange and refresh. If `oauth.authorization_metadata` advertises `authorization_response_iss_parameter_supported`, return `AuthorizationCodeResult(code, state, iss)` with the callback's `iss`. A missing or mismatched issuer stops the exchange.

### Keep a rotating refresh alive across request cancellation

The default `OAuthClientProvider` refresh runs inside the HTTP request and writes to `TokenStorage`. For a host-managed grant, use `start_refresh` instead of racing automatic refresh against the same grant. Keep one refresh per leased grant in a session-level AnyIO task group. Pass the selected issuer's trusted metadata and registration. Supply `leased_client_id` when the grant records one. The SDK checks it and any registration in `TokenStorage` against `client_info.client_id` before exchange:

```python
import anyio

# group and client belong to the session, outside individual request scopes.
deadline = anyio.current_time() + 30

async def publish(tokens):
    # Host transaction: check generation and deadline at commit, then replace.
    return await store.replace_if_current(lease, tokens, deadline=deadline)

owner = oauth.start_refresh(
    group, client, metadata=metadata, client_info=registration,
    leased_client_id=lease.client_id,
    issuer=lease.issuer, resource=lease.resource, refresh_token=lease.refresh_token,
    deadline=deadline, publish=publish,
)
await owner.wait()
```

`publish` must return `False` if logout or a newer login invalidated the lease. The SDK never writes this result to `TokenStorage`. Each waiter reloads the active grant after `wait()` succeeds. Cancelling a waiter leaves the exchange running. Use `await owner.shutdown()` to cancel unfinished work. If the deadline expires or shutdown interrupts publication after rotation, the user may need to sign in again.

A failed token endpoint response raises `OAuthTokenEndpointError`, a subclass of `OAuthTokenError`. Inspect `status`, `refresh`, `retryable`, `error` and `retry_after` (raw `Retry-After` header). Treat endpoint fields as untrusted. For `refresh_rejected`, prompt for sign-in; for `provider_failed`, apply your retry policy. Refresh failures propagate instead of opening the browser automatically.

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

### Private Key JWT & Workload Identity Examples

```python
from agenthooksprotocol.oauth import (
    JwtBearerAuth,
    PrivateKeyJWTOAuthProvider,
    TOKEN_TYPE_ID_JAG,
    TOKEN_TYPE_ID_TOKEN,
    TokenExchangeAuth,
)

# RFC 7523 private_key_jwt (PEM/JWK or custom KMS assertion_signer)
pkjwt_auth = PrivateKeyJWTOAuthProvider(
    client_id="harness-service",
    private_key=pem_or_jwk,
    algorithm="ES256",
    key_id="key-2026-01",
    server_url="https://hooks.example.com/ahp",
)

# RFC 7523 jwt-bearer (clientless workload identity)
workload_auth = JwtBearerAuth(
    assertion_provider=fetch_k8s_or_oidc_jwt,
    server_url="https://hooks.example.com/ahp",
    scope="hooks:intercept",
)

# RFC 8693 token-exchange (Enterprise-Managed Authorization / ID-JAG)
exchange_auth = TokenExchangeAuth(
    subject_token_provider=get_user_id_token,
    subject_token_type=TOKEN_TYPE_ID_TOKEN,
    requested_token_type=TOKEN_TYPE_ID_JAG,
    resource="https://hooks.example.com/ahp",
    token_url="https://idp.example.com/oauth/token",
)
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
