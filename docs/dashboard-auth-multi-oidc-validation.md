# Simultaneous Authentik + Entra validation

Validated against `JMilthaler/hermes-agent` commit
`2ae96939f53b0cc0aa82868fc9a44702f3dd6c09` with a deterministic,
non-networked proof in
`tests/hermes_cli/test_dashboard_auth_multi_oidc_validation.py`.

## Decision

Independent Authentik and Microsoft Entra login is **not safe to enable yet**.
The core dashboard-auth registry, chooser, callback dispatch, session provider
field, and Basic password path can represent three independent choices. However,
refresh and logout use provider scanning rather than authoritative token
ownership. That can disclose an opaque refresh token to the wrong provider, can
block a valid owner's refresh when a foreign verifier is unavailable, and sends
the token to every provider during logout.

The implementation is therefore **conditionally supportable after the three
ownership defects below and the single-instance configuration gap are fixed**.
It is not currently supported merely by adding a second plugin instance.

## Validation method

The focused test registers three independent providers through the real registry:

- `authentik`: deterministic OIDC stand-in
- `entra`: deterministic OIDC stand-in
- `basic`: deterministic password break-glass stand-in

It then drives the real FastAPI routes, auth middleware, and cookie helpers with
`TestClient`. No production configuration, identity-provider registration,
credential, network endpoint, or browser session is touched. Strict `xfail`
tests encode security requirements that current code does not meet; an
unexpected pass will fail the suite and force the marker to be removed.

Command:

```text
uv run --isolated --extra dev pytest -q -rxX \
  tests/hermes_cli/test_dashboard_auth_multi_oidc_validation.py
```

Observed result:

```text
9 passed, 3 xfailed, 2 warnings
```

The warnings are pre-existing Starlette/httpx and invalid-escape deprecations.

## Results

| Requirement | Result | Evidence / observed behavior |
|---|---|---|
| First-login routing | PASS | The provider endpoint returned `authentik`, `entra`, and `basic` in registration order. Explicit Authentik and Entra starts redirected to distinct simulated authorities and generated distinct state. With three choices, no provider was silently selected. |
| Selected-provider failure and manual fallback | PASS | Authentik start/discovery failure returned 503. Entra start and Basic password login remained independently usable. There is intentionally no automatic identity fallback. |
| Callback isolation | PASS | The callback resolved the provider embedded in the PKCE cookie. Tampering the provider from Authentik to Entra caused a 400 and Entra could not consume Authentik state. |
| Session isolation | PASS, limited | Two providers returning the same subject, email, and display name produced sessions whose verified `provider` remained distinct. The test does not establish a durable `(provider, issuer, subject)` account key because the current `Session` model carries provider but not issuer. |
| Authentik refresh renewal | PASS with accurate hint | An RT-only Authentik session refreshed through Authentik and rewrote access, refresh, and provider cookies; Entra was not called. |
| Entra refresh renewal | PASS with accurate hint | The equivalent Entra RT-only flow refreshed through Entra and did not call Authentik. |
| Expired/revoked refresh token | PASS for terminal rejection | When all providers rejected a simulated revoked token, Hermes returned 401 `session_expired` and cleared session cookies. |
| Basic break-glass during either OIDC outage | PASS | A fresh Basic login overwrote stale Authentik or Entra cookies while that OIDC verifier was unavailable; `/api/auth/me` then authenticated as `basic`. The bootstrap login endpoints are public. |
| Foreign verifier failure while owner AT is expired | FAIL / strict xfail | The hinted owner returned `None` for the expired AT; a later foreign provider raised `ProviderError`; middleware returned 503 before attempting the owner's valid refresh token. |
| Provider failure without cross-provider RT disclosure | FAIL / strict xfail | When the hinted owner token endpoint was unavailable, `_attempt_refresh` submitted the same opaque RT to the remaining OIDC and Basic providers. |
| Owner-only logout | FAIL / strict xfail | `/auth/logout` invoked `revoke_session` on Authentik, Entra, and Basic with the Authentik refresh token before clearing local cookies. Local cookie clearing itself remained best-effort and offline-safe. |

## Required code changes

1. **Authoritative token ownership**
   - Bind provider identity to the session in a signed or otherwise
     integrity-protected envelope; do not treat the mutable provider cookie as a
     security authority.
   - Route verify fallback, cookie refresh, native refresh, and logout to the
     owner only once ownership is known.
   - Keep the provider cookie as a migration/ordering hint only.

2. **Verification classification**
   - A provider must distinguish “foreign token” from “my issuer is
     unavailable.”
   - An expired token owned by Authentik must reach Authentik refresh even if
     Entra JWKS is unavailable, and vice versa.
   - Preserve current 503/no-cookie-clear behavior when the actual owner is
     unavailable; return 401 and clear cookies only after the owner confirms
     expiry/revocation.

3. **Owner-only logout**
   - Clear local cookies regardless of IdP reachability.
   - Revoke only through the session owner. Never broadcast an opaque bearer or
     refresh token to another provider.
   - If remote OIDC end-session is added, resolve it from the recorded owner
     after local invalidation.

4. **Second provider implementation/configuration**
   - The bundled generic plugin currently has one `self-hosted` identity and one
     `dashboard.oauth.self_hosted` configuration namespace. Add an Entra plugin
     or reusable multi-instance provider factory with a unique stable name,
     display name, issuer, client ID/secret, scopes, and claim policy.
   - Preserve the existing `self-hosted` Authentik name and settings for cookie
     and deployment compatibility.
   - Use a tenant-GUID Entra v2 issuer initially and request `offline_access`
     when refresh renewal is required. Keep Authentik and Entra secrets and
     redirect registrations separate.

5. **Principal provenance**
   - Extend session/audit identity to retain canonical issuer and subject in
     addition to provider. Treat `(provider, issuer, sub)` as the principal
     boundary; never merge on email or display name.

## Rollout acceptance criteria

- The three strict xfails pass without markers after ownership-aware routing is
  implemented.
- Authentik, Entra, and Basic remain visible as three explicit choices.
- Starting or completing one OIDC provider cannot consume the other's state,
  code, token, discovery cache, client credential, or callback.
- Both providers rotate refresh tokens independently; an omitted replacement
  retains the old token only for its owner.
- Owner outage returns 503 without clearing cookies or contacting another IdP.
  Owner-confirmed expiry/revocation returns 401 and clears cookies.
- Logout clears local state offline and contacts at most the recorded owner.
- Basic login works from `/login` while either or both OIDC providers are down.
- Real tenant staging validates Authentik and Entra discovery, authorization,
  callback registration, ID-token issuer/audience/nonce, refresh rotation,
  revocation, and logout before production rollout.

## Limitations

- No Authentik or Entra credentials were available or required, so this is a
  component-level proof, not a live tenant or browser validation.
- The stand-ins validate Hermes routing/lifecycle behavior, not Entra app-role,
  tenant, group-overage, CA/MFA, or real JWKS semantics.
- The proof does not configure a second production plugin; current source has no
  independent Entra configuration slot.
- “Basic” here means Hermes' local username/password provider, not reverse-proxy
  HTTP Basic. Reverse-proxy break-glass behavior is deployment-owned and needs a
  separate staging test if that is the intended mechanism.
- IdP front-channel logout and provider `end_session_endpoint` behavior are not
  implemented by the current dashboard-auth stack and therefore cannot be
  validated end to end.
