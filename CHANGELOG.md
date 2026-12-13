# Changelog

## [0.18.0](https://github.com/agenthooksprotocol/python-sdk/compare/v0.17.0...v0.18.0) (2026-12-13)


### ⚠ BREAKING CHANGES

* **oauth:** expose token failures and support host-owned refresh ([#66](https://github.com/agenthooksprotocol/python-sdk/issues/66))

### Features

* **oauth:** expose token failures and support host-owned refresh ([#66](https://github.com/agenthooksprotocol/python-sdk/issues/66)) ([ecdc30d](https://github.com/agenthooksprotocol/python-sdk/commit/ecdc30d98e5b4494bc4ad5fc579d5bab28c46b0d))

## [0.17.0](https://github.com/agenthooksprotocol/python-sdk/compare/v0.16.0...v0.17.0) (2026-12-12)


### Features

* **oauth:** add private_key_jwt, workload identity grants, and SSRF guard ([#64](https://github.com/agenthooksprotocol/python-sdk/issues/64)) ([37410a1](https://github.com/agenthooksprotocol/python-sdk/commit/37410a1123f9085b3658adf2dc213c0a234381f5))

## [0.16.0](https://github.com/agenthooksprotocol/python-sdk/compare/v0.15.0...v0.16.0) (2026-12-11)


### ⚠ BREAKING CHANGES

* **oauth:** align client and server OAuth with MCP SDK ([#62](https://github.com/agenthooksprotocol/python-sdk/issues/62))

### Features

* **oauth:** align client and server OAuth with MCP SDK ([#62](https://github.com/agenthooksprotocol/python-sdk/issues/62)) ([1b6b3b6](https://github.com/agenthooksprotocol/python-sdk/commit/1b6b3b6359cb458fab6dd0166f58b2c34dd39e69))

## [0.15.0](https://github.com/agenthooksprotocol/python-sdk/compare/v0.14.0...v0.15.0) (2026-11-22)


### ⚠ BREAKING CHANGES

* **oauth:** SDK scope handling follows the spec decide/complete/classify procedure. Only host-required, explicit and 403-challenged scopes are required; a 401 scope is a hint only; scoped errors carry the full required set, sorted, and host errors carry none; outcomes that need no authorization-server request make none; client credentials always reissue; renewal and complete() error codes follow the spec mapping; complete() validates the callback and runs host policy before claiming the login; forced re-registration applies only to a client-credentials DCR client. OAuthClientConfiguration no longer raises ValueError for scope errors; OAuthBinding.scopes is None when omitted.

### Bug Fixes

* **oauth:** route every scope decision through one decide and classify ([#60](https://github.com/agenthooksprotocol/python-sdk/issues/60)) ([6ea571a](https://github.com/agenthooksprotocol/python-sdk/commit/6ea571a657ba16cd0fff7e1d890d3860a8497e72))

## [0.14.0](https://github.com/agenthooksprotocol/python-sdk/compare/v0.13.1...v0.14.0) (2026-11-19)


### ⚠ BREAKING CHANGES

* **oauth:** grants are keyed by the configured client identity, so stored grants from earlier versions are not found and users sign in again. PKCE logins register per login with their own redirect; pending logins are process-owned unless persisted, capped, and completed by state; loopback CIMD redirects match without the port and localhost is rejected. Client-credentials registration re-registers on invalid_client with a growing backoff and is replaced on host prepare only when forced. Options for removed mechanisms (PKCE registration records, proactive renewal, stable redirects, supersede) are gone.

### Features

* **oauth:** align client registration and pending logins with MCP clients ([#58](https://github.com/agenthooksprotocol/python-sdk/issues/58)) ([f22d539](https://github.com/agenthooksprotocol/python-sdk/commit/f22d5395c0683abe54e870467db6eba3ef4fa568))

## [0.13.1](https://github.com/agenthooksprotocol/python-sdk/compare/v0.13.0...v0.13.1) (2026-11-18)


### Bug Fixes

* **oauth:** treat blank token scopes as omitted and retry skipped configuration backends ([#56](https://github.com/agenthooksprotocol/python-sdk/issues/56)) ([5151d4a](https://github.com/agenthooksprotocol/python-sdk/commit/5151d4ada221b8ece4cc2bcc1b04717fca5eaa9b))

## [0.13.0](https://github.com/agenthooksprotocol/python-sdk/compare/v0.12.0...v0.13.0) (2026-11-17)


### ⚠ BREAKING CHANGES

* **oauth:** add client registration via CIMD and DCR and typed auth diagnostics ([#54](https://github.com/agenthooksprotocol/python-sdk/issues/54))

### Features

* **oauth:** add client registration via CIMD and DCR and typed auth diagnostics ([#54](https://github.com/agenthooksprotocol/python-sdk/issues/54)) ([ebd774b](https://github.com/agenthooksprotocol/python-sdk/commit/ebd774b76b6ccf688e2afe1d1422be0ff83d3fa8))

## [0.12.0](https://github.com/agenthooksprotocol/python-sdk/compare/v0.11.0...v0.12.0) (2026-11-17)


### ⚠ BREAKING CHANGES

* **auth:** add composable providers and managed OAuth ([#51](https://github.com/agenthooksprotocol/python-sdk/issues/51))

### Features

* **auth:** add composable providers and managed OAuth ([#51](https://github.com/agenthooksprotocol/python-sdk/issues/51)) ([7665de1](https://github.com/agenthooksprotocol/python-sdk/commit/7665de1391d1965c02c1828d42cb229e813e5b78))

## [0.11.0](https://github.com/agenthooksprotocol/python-sdk/compare/v0.10.1...v0.11.0) (2026-11-04)


### ⚠ BREAKING CHANGES

* admit discovered uploads without separate approval ([#49](https://github.com/agenthooksprotocol/python-sdk/issues/49))

### Features

* admit discovered uploads without separate approval ([#49](https://github.com/agenthooksprotocol/python-sdk/issues/49)) ([7414f56](https://github.com/agenthooksprotocol/python-sdk/commit/7414f56e2d653faf90729cf11214e0826c7a89ca))

## [0.10.1](https://github.com/agenthooksprotocol/python-sdk/compare/v0.10.0...v0.10.1) (2026-10-24)


### Bug Fixes

* support dynamic configuration in Python server handlers ([#47](https://github.com/agenthooksprotocol/python-sdk/issues/47)) ([935efda](https://github.com/agenthooksprotocol/python-sdk/commit/935efda939fc1c73482963754d7c5c3e193e2055))

## [0.10.0](https://github.com/agenthooksprotocol/python-sdk/compare/v0.9.0...v0.10.0) (2026-10-24)


### Features

* discover backend configuration with shared typed declarations ([#45](https://github.com/agenthooksprotocol/python-sdk/issues/45)) ([2ed016a](https://github.com/agenthooksprotocol/python-sdk/commit/2ed016a0bb0dda58d3f74a223d12fed15a472cf8))

## [0.9.0](https://github.com/agenthooksprotocol/python-sdk/compare/v0.8.0...v0.9.0) (2026-10-17)


### Features

* add intercepts static lookup ([#43](https://github.com/agenthooksprotocol/python-sdk/issues/43)) ([fb049d2](https://github.com/agenthooksprotocol/python-sdk/commit/fb049d2d71551b26019d71df2190ea3d01374089))

## [0.8.0](https://github.com/agenthooksprotocol/python-sdk/compare/v0.7.1...v0.8.0) (2026-10-17)


### Features

* deliver scoped HTTP registration headers ([#41](https://github.com/agenthooksprotocol/python-sdk/issues/41)) ([6e0acd3](https://github.com/agenthooksprotocol/python-sdk/commit/6e0acd3171af298ee07f56e7313fbfcbb2c1e37f))

## [0.7.1](https://github.com/agenthooksprotocol/python-sdk/compare/v0.7.0...v0.7.1) (2026-10-14)


### Performance Improvements

* accelerate canonical schema validation with scoped union plans ([#38](https://github.com/agenthooksprotocol/python-sdk/issues/38)) ([2033b99](https://github.com/agenthooksprotocol/python-sdk/commit/2033b995484ce775627eed803dfd31b0b3e0c358))

## [0.7.0](https://github.com/agenthooksprotocol/python-sdk/compare/v0.6.0...v0.7.0) (2026-10-13)


### ⚠ BREAKING CHANGES

* report harness identity on every event ([#36](https://github.com/agenthooksprotocol/python-sdk/issues/36))

### Features

* report harness identity on every event ([#36](https://github.com/agenthooksprotocol/python-sdk/issues/36)) ([f124532](https://github.com/agenthooksprotocol/python-sdk/commit/f124532f5fcd61b5643c2ec19f616ebe0d2e3215))

## [0.6.0](https://github.com/agenthooksprotocol/python-sdk/compare/v0.5.0...v0.6.0) (2026-10-13)


### ⚠ BREAKING CHANGES

* event-specific capabilities, stdio env, JSON-RPC conformance, and stdio client reader ([#33](https://github.com/agenthooksprotocol/python-sdk/issues/33))

### Features

* event-specific capabilities, stdio env, JSON-RPC conformance, and stdio client reader ([#33](https://github.com/agenthooksprotocol/python-sdk/issues/33)) ([5b152f8](https://github.com/agenthooksprotocol/python-sdk/commit/5b152f86388d3a0b4d99d7c06f853b5e87931c6f))

## [0.5.0](https://github.com/agenthooksprotocol/python-sdk/compare/v0.4.1...v0.5.0) (2026-10-12)


### ⚠ BREAKING CHANGES

* replace draft compatibility surfaces with typed event APIs

### Features

* replace draft compatibility surfaces with typed event APIs ([69f91ce](https://github.com/agenthooksprotocol/python-sdk/commit/69f91cef780c26cc53e51eaeccdb996ca1ec8a56))


### Bug Fixes

* sync merged canonical provenance and pre-major release policy ([8bb1e29](https://github.com/agenthooksprotocol/python-sdk/commit/8bb1e298826365f6db91773071a15ea9374291c3))

## [0.4.1](https://github.com/agenthooksprotocol/python-sdk/compare/v0.4.0...v0.4.1) (2026-10-11)


### Bug Fixes

* hydrate typed consumer outcomes and bind codec results ([557c75a](https://github.com/agenthooksprotocol/python-sdk/commit/557c75aef4e20e6ef11660c8790e80f86cca463a))

## [0.4.0](https://github.com/agenthooksprotocol/python-sdk/compare/v0.3.0...v0.4.0) (2026-10-11)


### ⚠ BREAKING CHANGES

* Consumer input and result APIs use domain names, and internal SDK assembly helpers are no longer exported.

### Features

* enforce typed operation contracts and clean public APIs ([094426c](https://github.com/agenthooksprotocol/python-sdk/commit/094426c2c7aae3f43268c0e51b14b5d8356efc5b))

## [0.3.0](https://github.com/agenthooksprotocol/python-sdk/compare/v0.2.0...v0.3.0) (2026-10-10)


### Features

* support inline messages and coordinated attachment uploads ([#16](https://github.com/agenthooksprotocol/python-sdk/issues/16)) ([df75656](https://github.com/agenthooksprotocol/python-sdk/commit/df75656fd4f4f966efa4a9a1d0718f581c8fe9df))

## [0.2.0](https://github.com/agenthooksprotocol/python-sdk/compare/v0.1.1...v0.2.0) (2026-10-09)


### Features

* add invocation-owned attachments and retained result reads ([#13](https://github.com/agenthooksprotocol/python-sdk/issues/13)) ([8da3319](https://github.com/agenthooksprotocol/python-sdk/commit/8da3319be2b9af9cc0ac343fd65ecbf48ced8b8c))


### Documentation

* keep README focused on current API usage ([#15](https://github.com/agenthooksprotocol/python-sdk/issues/15)) ([fe1982c](https://github.com/agenthooksprotocol/python-sdk/commit/fe1982c5786e69239c027501aeb072a0a92a5fc6))

## [0.1.1](https://github.com/agenthooksprotocol/python-sdk/compare/v0.1.0...v0.1.1) (2026-10-09)


### Bug Fixes

* generate semantic typed Python model APIs ([#10](https://github.com/agenthooksprotocol/python-sdk/issues/10)) ([f9d9626](https://github.com/agenthooksprotocol/python-sdk/commit/f9d962657c95f6882f9a4a4cabf75e362cc68b84))

## 0.1.0 (2026-10-07)


### Features

* bootstrap Python SDK ([455fb5e](https://github.com/agenthooksprotocol/python-sdk/commit/455fb5eb8ff942fd774c5becf70bf6e62e3b37cb))
* expose the asynchronous public Python SDK ([#6](https://github.com/agenthooksprotocol/python-sdk/issues/6)) ([86785ec](https://github.com/agenthooksprotocol/python-sdk/commit/86785ecdc0a45cfd48cab3bcfb2d7173ac4865ad))
* implement draft runtime and interoperable adapters ([#3](https://github.com/agenthooksprotocol/python-sdk/issues/3)) ([7ce371c](https://github.com/agenthooksprotocol/python-sdk/commit/7ce371cb6db8b02e75291b36b6543676382d0b0f))


### Bug Fixes

* add SDK usage documentation ([5d29a07](https://github.com/agenthooksprotocol/python-sdk/commit/5d29a07f64610aa721769806489e6e0378b38683))
* align portable authentication with bearer and OAuth ([#4](https://github.com/agenthooksprotocol/python-sdk/issues/4)) ([151fe7c](https://github.com/agenthooksprotocol/python-sdk/commit/151fe7c3237418b67ade1dcb1113a9d6947d655e))
* keep SDK documentation focused ([b7eb195](https://github.com/agenthooksprotocol/python-sdk/commit/b7eb1953438e2d8c05eb6b121296030321f47144))
