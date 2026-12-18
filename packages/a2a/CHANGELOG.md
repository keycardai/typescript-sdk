## 0.8.2-keycardai-a2a (2026-12-17)

- Released for the dependency bump: `@keycardai/oauth` to `^0.47.0`.

## 0.8.1-keycardai-a2a (2026-12-10)
- fix(a2a): uniform 503 for ML-DSA on unsupported runtimes (#547)

## 0.8.0-keycardai-a2a (2026-12-10)

- Released for the dependency bump: `@keycardai/express` to `^0.13.0`.
- feat(a2a): configure standalone bearer signature algorithms (#538)

## 0.7.3-keycardai-a2a (2026-12-09)

- Released for the dependency bump: `@keycardai/oauth` to `^0.46.0`.

## 0.7.2-keycardai-a2a (2026-12-08)

- Released for the dependency bump: `@keycardai/oauth` to `^0.45.0`.

## 0.7.1-keycardai-a2a (2026-12-03)

- Released for the dependency bump: `@keycardai/oauth` to `^0.44.1`.

## 0.7.0-keycardai-a2a (2026-11-28)

### BREAKING CHANGE

- fix(a2a)!: scope task ownership by token subject (#474)

## 0.6.1-keycardai-a2a (2026-11-26)
- fix(a2a): enforce trusted invocation redirect origins (#445)

## 0.6.0-keycardai-a2a (2026-11-26)

### BREAKING CHANGE

- feat(a2a)!: require trusted delegation endpoint origins (#435)

  delegation to an agent whose card names a JSON-RPC endpoint on a different origin now throws A2ADiscoveryError. Allow gateway origins with the trustedEndpointOrigins option.

## 0.5.0-keycardai-a2a (2026-11-26)
- feat(a2a): bound decoded peer replies (#425)

## 0.4.2-keycardai-a2a (2026-10-09)
- fix(a2a): require @a2a-js/sdk 1.3 and document JSON-RPC errors over HTTP 200 (#226)

## 0.4.1-keycardai-a2a (2026-10-08)
- fix(a2a): depend on an @keycardai/express that exports KEYCARD_ACCESS_TOKEN (#211)

## 0.4.0-keycardai-a2a (2026-09-07)

### BREAKING CHANGE

- feat(a2a): rebuild against @a2a-js/sdk 1.x, speak A2A protocol 1.0

  DelegationResult shape and error codes changed; 0.3-generation interop now requires legacyCompat.

## 0.3.0-keycardai-a2a (2026-07-30)
- fix(a2a): 401 challenges via requireBearerAuth, quickstart audience, agent card security scheme (#129)

## 0.2.0-keycardai-a2a (2026-05-06)
- feat(a2a): new @keycardai/a2a package (ACC-281) (#33)
