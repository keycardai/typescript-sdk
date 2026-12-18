## 0.11.3-keycardai-eve (2026-12-17)

- Released for the dependency bump: `@keycardai/oauth` to `^0.47.0`.

## 0.11.2-keycardai-eve (2026-12-09)

- Released for the dependency bump: `@keycardai/oauth` to `^0.46.0`.

## 0.11.1-keycardai-eve (2026-12-08)

- Released for the dependency bump: `@keycardai/oauth` to `^0.45.0`.

## 0.11.0-keycardai-eve (2026-12-03)
- feat(eve): support background access for interactive grants (#493)

## 0.10.1-keycardai-eve (2026-11-26)

## 0.10.0-keycardai-eve (2026-11-25)
- feat(eve): derive clientId from a workload identity credential (SDK-146) (#416)

## 0.9.2-keycardai-eve (2026-11-25)
- fix(eve): make transient impersonation failures retryable (#389)

## 0.9.1-keycardai-eve (2026-11-25)
- fix(eve): park for sign-in when refresh rejects a different client (#388)

## 0.9.0-keycardai-eve (2026-11-23)
- feat(eve): distinct failure reasons for a missing grant and an unknown user on impersonate (#368)

## 0.8.0-keycardai-eve (2026-11-23)
- feat(eve): sign users in as the Application with an applicationCredential (#369)
- feat(eve): impersonate() accepts an async userIdentifier (SDK-24) (#367)

## 0.7.8-keycardai-eve (2026-11-06)
- fix(eve): retry zone discovery after a failed attempt (#324)

## 0.7.7-keycardai-eve (2026-11-06)
- fix(eve): gateway MCP proxies are supported connections (#315)

## 0.7.6-keycardai-eve (2026-11-06)
- fix(eve): support eve 0.91 and the 1.0 release candidates (#314)

## 0.7.5-keycardai-eve (2026-10-29)
- fix(eve): support eve 0.83.2 (#282)

## 0.7.4-keycardai-eve (2026-10-22)
- fix(eve): support eve 0.82.0 (#275)

## 0.7.3-keycardai-eve (2026-10-20)
- fix(eve): support eve 0.81.1 (#264)
- test(eve): impersonate() puts an assertion credential's client assertion on the wire (ECO-455) (#268)

## 0.7.2-keycardai-eve (2026-10-20)

## 0.7.1-keycardai-eve (2026-10-16)
- fix(eve): support eve 0.80.0

## 0.7.0-keycardai-eve (2026-10-15)
- feat(eve): sign users in as the agent's Application through a stable callback route (ECO-452)

## 0.6.2-keycardai-eve (2026-10-13)
- fix(eve): support eve through 0.79 (#239)

## 0.6.1-keycardai-eve (2026-10-13)

## 0.6.0-keycardai-eve (2026-10-08)
- feat(eve): requireToolScopes and missingToolScopes for scope-gating a tool body (ECO-413) (#213)

## 0.5.0-keycardai-eve (2026-10-06)
- feat(eve): bind an interactive sign-in to the identity that asked (ECO-440) (#207)

## 0.4.0-keycardai-eve (2026-10-06)

### BREAKING CHANGE

- feat(eve)!: track eve 0.71 (ECO-441) (#205)

  the eve peer range is now >=0.71.3 <0.72.0.

## 0.3.0-keycardai-eve (2026-09-17)

### BREAKING CHANGE

- feat(eve)!: keep and refresh interactive grants, keyed by principal and resource (ECO-416, ECO-417) (#192)

  AuthorizedToken and AuthorizedTokenStore are replaced by AuthorizedGrant and the async GrantStore, keyed by principal; evict is async; two interactive() definitions sharing a connectionName throw at definition.

## 0.2.0-keycardai-eve (2026-09-17)

### BREAKING CHANGE

- fix(eve)!: support eve 0.54.x and register the OAuth client per attempt (#176)

  `requireAuthOnUnauthorized` no longer takes a `reason`
  option and no longer synthesizes one. Its options are eve's `ToolAuthOptions`
  (`connection`, `displayName`, `authKey`) and are forwarded unchanged. The
  connection definitions returned by `asSelf`, `onBehalfOf`, `impersonate` and
  `interactive` no longer carry `displayName`; name the connection through the
  challenge or at the tool call site instead.
