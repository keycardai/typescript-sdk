## 0.13.4-keycardai-express (2026-12-17)

- Released for the dependency bump: `@keycardai/oauth` to `^0.47.0`.

## 0.13.3-keycardai-express (2026-12-16)

## 0.13.2-keycardai-express (2026-12-15)

## 0.13.1-keycardai-express (2026-12-10)
- fix(express): uniform 503 for ML-DSA on unsupported runtimes (#546)

## 0.13.0-keycardai-express (2026-12-10)
- feat(express): configure bearer signature algorithms (#534)

## 0.12.4-keycardai-express (2026-12-09)

- Released for the dependency bump: `@keycardai/oauth` to `^0.46.0`.

## 0.12.3-keycardai-express (2026-12-08)

- Released for the dependency bump: `@keycardai/oauth` to `^0.45.0`.

## 0.12.2-keycardai-express (2026-12-03)

- Released for the dependency bump: `@keycardai/oauth` to `^0.44.1`.

## 0.12.1-keycardai-express (2026-12-01)
- fix(express): match the Host port without a backtracking regex (#477)

## 0.12.0-keycardai-express (2026-11-26)
- feat(express): token introspection in the bearer middleware (#469)

## 0.11.0-keycardai-express (2026-11-26)
- feat(express): bind bearer auth and discovery to a resource identifier (#432)

## 0.10.0-keycardai-express (2026-11-25)
- feat(express): accept multiple bearer token audiences (#411)

## 0.9.6-keycardai-express (2026-11-25)

## 0.9.5-keycardai-express (2026-11-24)
- fix(express): accept a URN resource that matches the configured audience in requireBearerAuth (#377)

## 0.9.4-keycardai-express (2026-10-12)
- fix(express): answer 503 when the zone's signing keys can't be fetched (SDK-20) (#232)

## 0.9.3-keycardai-express (2026-10-09)
- fix(express): depend on @keycardai/oauth by caret range so zone id validation reaches express users (ECO-156) (#222)

## 0.9.2-keycardai-express (2026-10-09)
- fix(express): subdomainZoneResolver returns no zone for a Host label that isn't a DNS label (ECO-156) (#216)

## 0.9.1-keycardai-express (2026-09-16)
- fix(express): stop rewriting the proxied authorization_endpoint (SDK-3) (#178)

## 0.9.0-keycardai-express (2026-07-30)
- fix(express): JWKS error mapping, Express 4 host semantics, factory passthrough, doc fixes (#127)

## 0.8.0-keycardai-express (2026-06-22)
- feat(express): add requestScopes to the grant surface

## 0.7.0-keycardai-express (2026-06-15)
- feat(express): zone-scoped bearer verification and issuer-keyed grant plumbing

## 0.5.0-keycardai-express (2026-06-12)

### BREAKING CHANGE

- feat(express)!: grant fail-fast 401, stacking merge, and impersonation

  requests without a bearer token are rejected with 401
  before the handler runs.

## 0.4.0-keycardai-express (2026-06-12)
- feat(express): add OPTIONS preflight and optional JWKS route to keycardMetadataRouter

## 0.3.0-keycardai-express (2026-05-06)
- feat(express): per-request zone resolution in grant() middleware (ACC-280) (#32)

## 0.2.0-keycardai-express (2026-05-06)
- feat(express): new @keycardai/express package (ACC-193) (#23)
