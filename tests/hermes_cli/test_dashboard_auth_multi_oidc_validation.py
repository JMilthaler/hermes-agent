"""Focused contract validation for simultaneous Authentik + Entra operation.

The providers below are deterministic, in-process OIDC stand-ins.  They exercise
Hermes' real provider registry, routes, middleware, and cookies without contacting
or changing either identity provider.  Strict xfails are requirements that the
current provider-stacking implementation does not yet satisfy safely.
"""
from __future__ import annotations

import time
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient

from hermes_cli import web_server
from hermes_cli.dashboard_auth import (
    DashboardAuthProvider,
    InvalidCodeError,
    InvalidCredentialsError,
    LoginStart,
    ProviderError,
    RefreshExpiredError,
    Session,
    clear_providers,
    register_provider,
)
from hermes_cli.dashboard_auth.cookies import (
    SESSION_AT_COOKIE,
    SESSION_PROVIDER_COOKIE,
    SESSION_RT_COOKIE,
)
from hermes_cli.dashboard_auth.routes import _reset_password_rate_limit


class SimulatedOIDCProvider(DashboardAuthProvider):
    """Provider double with independent state, tokens, failures, and counters."""

    # Registry protocol validation is class-based; instances replace these
    # placeholders with the independent provider identities under test.
    name = "simulated-oidc"
    display_name = "Simulated OIDC"

    def __init__(self, name: str):
        self.name = name
        self.display_name = name.title()
        self.start_unavailable = False
        self.verify_unavailable = False
        self.refresh_unavailable = False
        self.pending_states: set[str] = set()
        self.refresh_calls: list[str] = []
        self.revoke_calls: list[str] = []
        self._sequence = 0

    def start_login(self, *, redirect_uri: str) -> LoginStart:
        if self.start_unavailable:
            raise ProviderError(f"{self.name} discovery unavailable")
        self._sequence += 1
        state = f"{self.name}-state-{self._sequence}"
        verifier = f"{self.name}-verifier-{self._sequence}"
        self.pending_states.add(state)
        return LoginStart(
            redirect_url=f"https://{self.name}.example/authorize?state={state}",
            cookie_payload={
                "hermes_session_pkce": f"state={state};verifier={verifier}"
            },
        )

    def complete_login(
        self,
        *,
        code: str,
        state: str,
        code_verifier: str,
        redirect_uri: str,
    ) -> Session:
        if state not in self.pending_states or not code.startswith(f"{self.name}-"):
            raise InvalidCodeError("flow belongs to another provider")
        self.pending_states.remove(state)
        return self._session()

    def verify_session(self, *, access_token: str) -> Session | None:
        if self.verify_unavailable:
            raise ProviderError(f"{self.name} JWKS unavailable")
        if access_token == f"{self.name}-at-live":
            return self._session()
        return None

    def refresh_session(self, *, refresh_token: str) -> Session:
        self.refresh_calls.append(refresh_token)
        if self.refresh_unavailable:
            raise ProviderError(f"{self.name} token endpoint unavailable")
        if refresh_token != f"{self.name}-rt-live":
            raise RefreshExpiredError("unknown, expired, or revoked refresh token")
        return self._session()

    def revoke_session(self, *, refresh_token: str) -> None:
        self.revoke_calls.append(refresh_token)

    def _session(self) -> Session:
        return Session(
            user_id="same-subject",
            email="shared@example.test",
            display_name="Same Display Name",
            org_id=f"{self.name}-tenant",
            provider=self.name,
            expires_at=int(time.time()) + 3600,
            access_token=f"{self.name}-at-live",
            refresh_token=f"{self.name}-rt-live",
        )


class BreakGlassProvider(SimulatedOIDCProvider):
    name = "basic"
    display_name = "Break-glass password"
    supports_password = True

    def __init__(self):
        super().__init__("basic")
        self.display_name = "Break-glass password"

    def complete_password_login(self, *, username: str, password: str) -> Session:
        if username != "breakglass" or password != "test-only-credential":
            raise InvalidCredentialsError("invalid")
        return self._session()


@pytest.fixture
def provider_stack():
    clear_providers()
    _reset_password_rate_limit()
    authentik = SimulatedOIDCProvider("authentik")
    entra = SimulatedOIDCProvider("entra")
    basic = BreakGlassProvider()
    register_provider(authentik)
    register_provider(entra)
    register_provider(basic)

    previous = {
        "bound_host": getattr(web_server.app.state, "bound_host", None),
        "bound_port": getattr(web_server.app.state, "bound_port", None),
        "auth_required": getattr(web_server.app.state, "auth_required", None),
    }
    web_server.app.state.bound_host = "hermes.example"
    web_server.app.state.bound_port = 443
    web_server.app.state.auth_required = True
    client = TestClient(web_server.app, base_url="https://hermes.example")

    yield client, authentik, entra, basic

    client.close()
    clear_providers()
    _reset_password_rate_limit()
    for key, value in previous.items():
        setattr(web_server.app.state, key, value)


def _begin(client: TestClient, provider: str) -> tuple[str, str]:
    response = client.get(
        f"/auth/login?provider={provider}", follow_redirects=False
    )
    assert response.status_code == 302
    state = parse_qs(urlparse(response.headers["location"]).query)["state"][0]
    return state, response.headers["location"]


def _complete(client: TestClient, provider: str, state: str):
    return client.get(
        f"/auth/callback?code={provider}-code&state={state}",
        follow_redirects=False,
    )


def _set_session_cookies(
    client: TestClient, *, provider: str, access: str = "", refresh: str = ""
) -> None:
    client.cookies.clear()
    if access:
        client.cookies.set(SESSION_AT_COOKIE, access)
    if refresh:
        client.cookies.set(SESSION_RT_COOKIE, refresh)
    client.cookies.set(SESSION_PROVIDER_COOKIE, provider)


def test_first_login_requires_explicit_choice_and_routes_each_provider(provider_stack):
    client, _authentik, _entra, _basic = provider_stack

    chooser = client.get("/api/auth/providers")
    assert chooser.status_code == 200
    assert [item["name"] for item in chooser.json()["providers"]] == [
        "authentik",
        "entra",
        "basic",
    ]
    login_page = client.get("/login", follow_redirects=False)
    assert login_page.status_code == 200
    assert "Authentik" in login_page.text
    assert "Entra" in login_page.text
    assert "Break-glass password" in login_page.text

    authentik_state, authentik_location = _begin(client, "authentik")
    entra_state, entra_location = _begin(client, "entra")
    assert authentik_location.startswith("https://authentik.example/")
    assert entra_location.startswith("https://entra.example/")
    assert authentik_state != entra_state


def test_selected_provider_failure_leaves_other_oidc_and_basic_available(provider_stack):
    client, authentik, _entra, _basic = provider_stack
    authentik.start_unavailable = True

    failed = client.get("/auth/login?provider=authentik", follow_redirects=False)
    assert failed.status_code == 503
    assert _begin(client, "entra")[1].startswith("https://entra.example/")

    basic = client.post(
        "/auth/password-login",
        json={
            "provider": "basic",
            "username": "breakglass",
            "password": "test-only-credential",
        },
    )
    assert basic.status_code == 200


def test_callback_is_bound_to_initiating_provider(provider_stack):
    client, authentik, entra, _basic = provider_stack
    state, _ = _begin(client, "authentik")

    # Tamper only the provider field in the server-set PKCE cookie.  Entra must
    # not be able to consume Authentik's state/code pair.
    pkce_name = next(name for name in client.cookies if "session_pkce" in name)
    raw = client.cookies.get(pkce_name)
    client.cookies.set(pkce_name, raw.replace("provider=authentik", "provider=entra"))
    mismatched = _complete(client, "authentik", state)

    assert mismatched.status_code == 400
    assert state in authentik.pending_states
    assert state not in entra.pending_states


def test_equal_display_identity_remains_provider_isolated(provider_stack):
    client, _authentik, _entra, _basic = provider_stack

    authentik_state, _ = _begin(client, "authentik")
    assert _complete(client, "authentik", authentik_state).status_code == 302
    authentik_me = client.get("/api/auth/me").json()

    client.cookies.clear()
    entra_state, _ = _begin(client, "entra")
    assert _complete(client, "entra", entra_state).status_code == 302
    entra_me = client.get("/api/auth/me").json()

    assert authentik_me["user_id"] == entra_me["user_id"]
    assert authentik_me["email"] == entra_me["email"]
    assert authentik_me["provider"] == "authentik"
    assert entra_me["provider"] == "entra"


@pytest.mark.parametrize("provider", ["authentik", "entra"])
def test_owner_hinted_refresh_renews_and_rotates_each_provider(
    provider_stack, provider
):
    client, authentik, entra, _basic = provider_stack
    owners = {"authentik": authentik, "entra": entra}
    other = entra if provider == "authentik" else authentik
    _set_session_cookies(
        client, provider=provider, refresh=f"{provider}-rt-live"
    )

    renewed = client.get("/api/auth/me")

    assert renewed.status_code == 200
    assert renewed.json()["provider"] == provider
    assert owners[provider].refresh_calls == [f"{provider}-rt-live"]
    assert other.refresh_calls == []
    assert any(
        SESSION_RT_COOKIE in item and f"{provider}-rt-live" in item
        for item in renewed.headers.get_list("set-cookie")
    )


def test_revoked_refresh_token_clears_session_and_requires_login(provider_stack):
    client, _authentik, _entra, _basic = provider_stack
    _set_session_cookies(
        client, provider="authentik", refresh="authentik-rt-revoked"
    )

    expired = client.get("/api/auth/me")

    assert expired.status_code == 401
    assert expired.json()["error"] == "session_expired"
    assert any(
        SESSION_RT_COOKIE in item and "Max-Age=0" in item
        for item in expired.headers.get_list("set-cookie")
    )


@pytest.mark.parametrize("failed_provider", ["authentik", "entra"])
def test_basic_break_glass_overwrites_stale_oidc_session_during_outage(
    provider_stack, failed_provider
):
    client, authentik, entra, _basic = provider_stack
    failing = authentik if failed_provider == "authentik" else entra
    failing.verify_unavailable = True
    _set_session_cookies(
        client,
        provider=failed_provider,
        access=f"{failed_provider}-at-stale",
        refresh=f"{failed_provider}-rt-live",
    )

    login = client.post(
        "/auth/password-login",
        json={
            "provider": "basic",
            "username": "breakglass",
            "password": "test-only-credential",
        },
    )
    assert login.status_code == 200
    me = client.get("/api/auth/me")
    assert me.status_code == 200
    assert me.json()["provider"] == "basic"


@pytest.mark.xfail(
    strict=True,
    reason="expired owner token is blocked by a foreign ProviderError before refresh",
)
def test_foreign_jwks_failure_does_not_block_owner_refresh(provider_stack):
    client, _authentik, entra, _basic = provider_stack
    entra.verify_unavailable = True
    _set_session_cookies(
        client,
        provider="authentik",
        access="authentik-at-expired",
        refresh="authentik-rt-live",
    )

    response = client.get("/api/auth/me")

    assert response.status_code == 200
    assert response.json()["provider"] == "authentik"


@pytest.mark.xfail(
    strict=True,
    reason="refresh fallback sends one provider's opaque token to other providers",
)
def test_owner_outage_never_discloses_refresh_token_to_other_provider(provider_stack):
    client, authentik, entra, basic = provider_stack
    authentik.refresh_unavailable = True
    _set_session_cookies(
        client, provider="authentik", refresh="authentik-rt-live"
    )

    response = client.get("/api/auth/me")

    assert response.status_code == 503
    assert authentik.refresh_calls == ["authentik-rt-live"]
    assert entra.refresh_calls == []
    assert basic.refresh_calls == []


@pytest.mark.xfail(
    strict=True,
    reason="logout currently broadcasts the refresh token to every provider",
)
def test_logout_revokes_only_token_owner(provider_stack):
    client, authentik, entra, basic = provider_stack
    _set_session_cookies(
        client,
        provider="authentik",
        access="authentik-at-live",
        refresh="authentik-rt-live",
    )

    response = client.post("/auth/logout", follow_redirects=False)

    assert response.status_code == 302
    assert authentik.revoke_calls == ["authentik-rt-live"]
    assert entra.revoke_calls == []
    assert basic.revoke_calls == []
