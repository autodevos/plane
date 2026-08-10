# Copyright (c) 2023-present Plane Software, Inc. and contributors
# SPDX-License-Identifier: AGPL-3.0-only
# See the LICENSE file for details.

"""
Contract tests for the generic OIDC connector (initiate + callback views).

The IdP (discovery, JWKS, token endpoint, userinfo endpoint) is fully mocked —
no live FusionAuth/IdP is contacted. Covers:
  * provider disabled when IS_OIDC_ENABLED / issuer / client id / secret are absent
  * full happy-path login (discovery -> authorize -> token -> id_token
    validation -> userinfo -> user created & logged in)
  * verified-email guard: `email_verified: false` -> rejected, no user created
  * id_token signature rejected (signed by a key not in the IdP's JWKS) ->
    no user created
  * `state` (CSRF) mismatch on callback -> rejected before any provider call
"""

import json
import time
import uuid
from unittest.mock import MagicMock, patch

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from django.core.cache import cache
from django.test import Client
from django.urls import reverse
from django.utils import timezone
from jwt import encode as jwt_encode
from jwt.algorithms import RSAAlgorithm

from plane.db.models import User
from plane.license.models import Instance

ISSUER = "https://idp.test"
CLIENT_ID = "plane-client"
CLIENT_SECRET = "plane-client-secret"  # noqa: S105 - test fixture, not a real secret
AUTHORIZATION_ENDPOINT = f"{ISSUER}/oauth2/authorize"
TOKEN_ENDPOINT = f"{ISSUER}/oauth2/token"
USERINFO_ENDPOINT = f"{ISSUER}/oauth2/userinfo"
JWKS_URI = f"{ISSUER}/.well-known/jwks.json"
KID = "test-kid"

OIDC_ENV = {
    "IS_OIDC_ENABLED": "1",
    "OIDC_ISSUER": ISSUER,
    "OIDC_CLIENT_ID": CLIENT_ID,
    "OIDC_CLIENT_SECRET": CLIENT_SECRET,
    "OIDC_SCOPES": "openid email profile",
}


def _discovery_document():
    return {
        "issuer": ISSUER,
        "authorization_endpoint": AUTHORIZATION_ENDPOINT,
        "token_endpoint": TOKEN_ENDPOINT,
        "userinfo_endpoint": USERINFO_ENDPOINT,
        "jwks_uri": JWKS_URI,
    }


def _rsa_keypair():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private_key, private_key.public_key()


def _jwks_for(public_key):
    jwk = json.loads(RSAAlgorithm.to_jwk(public_key))
    jwk["kid"] = KID
    jwk["alg"] = "RS256"
    jwk["use"] = "sig"
    return {"keys": [jwk]}


def _id_token(private_key, nonce, **overrides):
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": CLIENT_ID,
        "sub": "idp-subject-1",
        "email": "new.user@example.com",
        "email_verified": True,
        "nonce": nonce,
        "iat": now,
        "exp": now + 300,
    }
    claims.update(overrides)
    return jwt_encode(claims, private_key, algorithm="RS256", headers={"kid": KID})


def _json_response(payload, status_code=200):
    response = MagicMock()
    response.status_code = status_code
    response.json.return_value = payload
    if status_code >= 400:
        import requests

        response.raise_for_status.side_effect = requests.HTTPError(response=response)
    else:
        response.raise_for_status.side_effect = None
    return response


@pytest.fixture(autouse=True)
def _clear_cache():
    # Discovery/JWKS are cached — start every test from a clean cache so one
    # test's mocked IdP responses can't leak into another's assertions.
    cache.clear()
    yield
    cache.clear()


@pytest.fixture
def client():
    """Override the default pytest-django `client` fixture: a completed login
    persists `last_login_uagent` (NOT NULL), which a bare test client leaves
    unset (mirrors the `django_client` fixture in test_authentication.py)."""
    return Client(HTTP_USER_AGENT="Mozilla/5.0 (X11; Ubuntu; Linux x86_64) OIDCContractTest/1.0")


@pytest.fixture
def setup_instance(db):
    instance_id = uuid.uuid4() if not Instance.objects.exists() else Instance.objects.first().id
    instance, _ = Instance.objects.update_or_create(
        id=instance_id,
        defaults={
            "instance_name": "Test Instance",
            "instance_id": str(uuid.uuid4()),
            "current_version": "1.0.0",
            "domain": "http://localhost:8000",
            "last_checked_at": timezone.now(),
            "is_setup_done": True,
        },
    )
    return instance


def _mock_discovery_get(url, timeout=10, **kwargs):
    """Used where only the discovery document is ever expected to be
    fetched (the initiate flow never touches the JWKS or token endpoints)."""
    if url == f"{ISSUER}/.well-known/openid-configuration":
        return _json_response(_discovery_document())
    raise AssertionError(f"Unexpected GET: {url}")


@pytest.mark.contract
@pytest.mark.django_db
class TestOIDCInitiate:
    def test_disabled_when_not_configured(self, client, setup_instance):
        """No IS_OIDC_ENABLED / issuer / client id / secret -> OIDC_NOT_CONFIGURED,
        and the client is redirected rather than 500ing."""
        url = reverse("oidc-initiate")
        response = client.get(url)
        assert response.status_code == 302
        assert "OIDC_NOT_CONFIGURED" in response.url

    @patch("plane.authentication.provider.oauth.oidc.requests.get", side_effect=_mock_discovery_get)
    def test_redirects_to_authorization_endpoint(self, mock_get, client, setup_instance):
        with patch.dict("os.environ", OIDC_ENV):
            url = reverse("oidc-initiate")
            response = client.get(url)
        assert response.status_code == 302
        assert response.url.startswith(AUTHORIZATION_ENDPOINT)
        assert f"client_id={CLIENT_ID}" in response.url
        assert "nonce=" in response.url
        assert "state=" in response.url
        # state/nonce must be persisted for the callback to verify against
        assert client.session.get("state")
        assert client.session.get("oidc_nonce")


@pytest.mark.contract
@pytest.mark.django_db
class TestOIDCCallback:
    def _initiate(self, client):
        with (
            patch(
                "plane.authentication.provider.oauth.oidc.requests.get",
                side_effect=_mock_discovery_get,
            ),
            patch.dict("os.environ", OIDC_ENV),
        ):
            client.get(reverse("oidc-initiate"))
        return client.session["state"], client.session["oidc_nonce"]

    def _callback_mocks(self, id_token, jwks, userinfo):
        """Build the GET/POST dispatchers for every network call the callback
        flow makes: discovery, JWKS and userinfo all go through `requests.get`
        (the adapter and provider modules both do a plain `import requests`,
        so they share one module-level `requests.get` attribute — patching it
        once with a single URL-dispatching function is required; patching it
        per-module would just have the last-applied patch clobber the rest)."""

        def get_side_effect(url, timeout=10, headers=None, **kwargs):
            if url == f"{ISSUER}/.well-known/openid-configuration":
                return _json_response(_discovery_document())
            if url == JWKS_URI:
                return _json_response(jwks)
            if url == USERINFO_ENDPOINT:
                assert headers.get("Authorization") == "Bearer at-1"
                return _json_response(userinfo)
            raise AssertionError(f"Unexpected GET: {url}")

        def post_side_effect(url, data=None, headers=None, **kwargs):
            assert url == TOKEN_ENDPOINT
            assert data["client_id"] == CLIENT_ID
            assert data["client_secret"] == CLIENT_SECRET
            return _json_response({"access_token": "at-1", "id_token": id_token, "expires_in": 3600})

        return get_side_effect, post_side_effect

    def test_state_mismatch_rejected(self, client, setup_instance):
        self._initiate(client)
        url = reverse("oidc-callback") + "?code=abc&state=not-the-real-state"
        response = client.get(url)
        assert response.status_code == 302
        assert "OIDC_OAUTH_PROVIDER_ERROR" in response.url
        assert not User.objects.filter(email="new.user@example.com").exists()

    def test_missing_code_rejected(self, client, setup_instance):
        state, _ = self._initiate(client)
        url = reverse("oidc-callback") + f"?state={state}"
        response = client.get(url)
        assert response.status_code == 302
        assert "OIDC_OAUTH_PROVIDER_ERROR" in response.url

    def test_missing_session_nonce_rejected_no_account_created(self, client, setup_instance):
        """If the session's `oidc_nonce` is absent at callback (e.g. a
        replayed/duplicate callback hitting the endpoint a second time after
        the first request already popped it), the callback must reject
        outright rather than falling back to skipping the nonce check inside
        `validate_id_token`. No network call should even be needed to reject
        this — assert no id_token/JWKS mocking is required for the rejection
        to happen, by simply not patching `requests` at all here."""
        state, nonce = self._initiate(client)
        assert nonce  # sanity: initiate did set one
        session = client.session
        del session["oidc_nonce"]
        session.save()

        url = reverse("oidc-callback") + f"?code=auth-code-1&state={state}"
        response = client.get(url)

        assert response.status_code == 302
        assert "OIDC_OAUTH_PROVIDER_ERROR" in response.url
        assert not User.objects.filter(email="new.user@example.com").exists()

    def test_happy_path_creates_and_logs_in_user(self, client, setup_instance):
        state, nonce = self._initiate(client)
        private_key, public_key = _rsa_keypair()
        jwks = _jwks_for(public_key)
        id_token = _id_token(private_key, nonce)
        userinfo = {
            "sub": "idp-subject-1",
            "email": "new.user@example.com",
            "email_verified": True,
            "given_name": "New",
            "family_name": "User",
        }
        get_side_effect, post_side_effect = self._callback_mocks(id_token, jwks, userinfo)

        with (
            patch("requests.get", side_effect=get_side_effect),
            patch("requests.post", side_effect=post_side_effect),
            patch.dict("os.environ", OIDC_ENV),
        ):
            url = reverse("oidc-callback") + f"?code=auth-code-1&state={state}"
            response = client.get(url)

        assert response.status_code == 302
        user = User.objects.filter(email="new.user@example.com").first()
        assert user is not None
        assert user.is_active is True
        # The nonce is single-use: a replayed callback must not be able to
        # reuse it (the session key is popped on first use).
        assert "oidc_nonce" not in client.session

    def test_unverified_email_rejected_no_account_created(self, client, setup_instance):
        state, nonce = self._initiate(client)
        private_key, public_key = _rsa_keypair()
        jwks = _jwks_for(public_key)
        id_token = _id_token(private_key, nonce)
        userinfo = {
            "sub": "idp-subject-1",
            "email": "unverified@example.com",
            "email_verified": False,
        }
        get_side_effect, post_side_effect = self._callback_mocks(id_token, jwks, userinfo)

        with (
            patch("requests.get", side_effect=get_side_effect),
            patch("requests.post", side_effect=post_side_effect),
            patch.dict("os.environ", OIDC_ENV),
        ):
            url = reverse("oidc-callback") + f"?code=auth-code-1&state={state}"
            response = client.get(url)

        assert response.status_code == 302
        assert "OAUTH_PROVIDER_UNVERIFIED_EMAIL" in response.url
        assert not User.objects.filter(email="unverified@example.com").exists()

    def test_bad_id_token_signature_rejected_no_account_created(self, client, setup_instance):
        """id_token signed by a key that is NOT in the IdP's published JWKS
        (e.g. a forged token, or a stale/rotated key) must be rejected before
        userinfo is ever consulted, and no account may be created."""
        state, nonce = self._initiate(client)
        private_key, _ = _rsa_keypair()
        # JWKS published by the "real" IdP uses a DIFFERENT keypair.
        _, real_public_key = _rsa_keypair()
        jwks = _jwks_for(real_public_key)
        id_token = _id_token(private_key, nonce)
        userinfo = {"sub": "idp-subject-1", "email": "attacker@example.com", "email_verified": True}
        get_side_effect, post_side_effect = self._callback_mocks(id_token, jwks, userinfo)

        with (
            patch("requests.get", side_effect=get_side_effect),
            patch("requests.post", side_effect=post_side_effect),
            patch.dict("os.environ", OIDC_ENV),
        ):
            url = reverse("oidc-callback") + f"?code=auth-code-1&state={state}"
            response = client.get(url)

        assert response.status_code == 302
        assert "OIDC_INVALID_ID_TOKEN" in response.url
        assert not User.objects.filter(email="attacker@example.com").exists()

    def test_nonce_mismatch_rejected_no_account_created(self, client, setup_instance):
        state, _nonce = self._initiate(client)
        private_key, public_key = _rsa_keypair()
        jwks = _jwks_for(public_key)
        # Token carries a nonce that does NOT match the one issued at initiate.
        id_token = _id_token(private_key, nonce="attacker-supplied-nonce")
        userinfo = {"sub": "idp-subject-1", "email": "replay@example.com", "email_verified": True}
        get_side_effect, post_side_effect = self._callback_mocks(id_token, jwks, userinfo)

        with (
            patch("requests.get", side_effect=get_side_effect),
            patch("requests.post", side_effect=post_side_effect),
            patch.dict("os.environ", OIDC_ENV),
        ):
            url = reverse("oidc-callback") + f"?code=auth-code-1&state={state}"
            response = client.get(url)

        assert response.status_code == 302
        assert "OIDC_INVALID_ID_TOKEN" in response.url
        assert not User.objects.filter(email="replay@example.com").exists()
