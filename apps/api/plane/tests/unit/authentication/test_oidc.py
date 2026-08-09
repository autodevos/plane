# Copyright (c) 2023-present Plane Software, Inc. and contributors
# SPDX-License-Identifier: AGPL-3.0-only
# See the LICENSE file for details.

"""
Pure unit tests for OIDC discovery-document parsing and id_token validation
(``plane.authentication.utils.oidc``).

These tests build a real RSA keypair + real RS256-signed JWTs with PyJWT and
never touch a network, Postgres, or Redis (the module under test is
deliberately network-free) — they cover the security gate directly: valid
token; bad signature; wrong issuer; wrong audience; expired; nonce mismatch;
unknown `kid`; algorithm-confusion resistance; and discovery-document
validation (missing endpoint, issuer mismatch).
"""

import hashlib
import hmac
import json
import time

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from plane.authentication.utils.oidc import (
    OIDCValidationError,
    parse_discovery_document,
    validate_id_token,
)

ISSUER = "https://idp.example.com"
AUDIENCE = "client-123"
KID = "test-signing-key"


def _rsa_jwk(public_key, kid=KID, alg="RS256"):
    jwk = json.loads(RSAAlgorithm.to_jwk(public_key))
    jwk["kid"] = kid
    jwk["alg"] = alg
    jwk["use"] = "sig"
    return jwk


@pytest.fixture(scope="module")
def rsa_keypair():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private_key, private_key.public_key()


@pytest.fixture
def jwks(rsa_keypair):
    _, public_key = rsa_keypair
    return {"keys": [_rsa_jwk(public_key)]}


def _make_token(private_key, kid=KID, algorithm="RS256", **overrides):
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "user-1",
        "email": "user@example.com",
        "email_verified": True,
        "nonce": "nonce-1",
        "iat": now,
        "exp": now + 300,
    }
    claims.update(overrides)
    headers = {"kid": kid} if kid is not None else {}
    return jwt.encode(claims, private_key, algorithm=algorithm, headers=headers)


class TestValidateIdToken:
    def test_valid_token_returns_claims(self, rsa_keypair, jwks):
        private_key, _ = rsa_keypair
        token = _make_token(private_key)
        claims = validate_id_token(token, jwks, issuer=ISSUER, audience=AUDIENCE, nonce="nonce-1")
        assert claims["sub"] == "user-1"
        assert claims["email"] == "user@example.com"

    def test_bad_signature_rejected(self, jwks):
        # Signed by a DIFFERENT private key than the one published in `jwks`.
        other_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        token = _make_token(other_private_key)
        with pytest.raises(OIDCValidationError):
            validate_id_token(token, jwks, issuer=ISSUER, audience=AUDIENCE, nonce="nonce-1")

    def test_wrong_issuer_rejected(self, rsa_keypair, jwks):
        private_key, _ = rsa_keypair
        token = _make_token(private_key, iss="https://attacker.example.com")
        with pytest.raises(OIDCValidationError):
            validate_id_token(token, jwks, issuer=ISSUER, audience=AUDIENCE, nonce="nonce-1")

    def test_wrong_audience_rejected(self, rsa_keypair, jwks):
        private_key, _ = rsa_keypair
        token = _make_token(private_key, aud="some-other-client")
        with pytest.raises(OIDCValidationError):
            validate_id_token(token, jwks, issuer=ISSUER, audience=AUDIENCE, nonce="nonce-1")

    def test_expired_token_rejected(self, rsa_keypair, jwks):
        private_key, _ = rsa_keypair
        now = int(time.time())
        token = _make_token(private_key, iat=now - 1000, exp=now - 500)
        with pytest.raises(OIDCValidationError):
            validate_id_token(token, jwks, issuer=ISSUER, audience=AUDIENCE, nonce="nonce-1")

    def test_nonce_mismatch_rejected(self, rsa_keypair, jwks):
        private_key, _ = rsa_keypair
        token = _make_token(private_key, nonce="a-different-nonce")
        with pytest.raises(OIDCValidationError):
            validate_id_token(token, jwks, issuer=ISSUER, audience=AUDIENCE, nonce="nonce-1")

    def test_missing_nonce_claim_rejected_when_nonce_expected(self, rsa_keypair, jwks):
        private_key, _ = rsa_keypair
        claims = {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": "user-1",
            "iat": int(time.time()),
            "exp": int(time.time()) + 300,
        }
        token = jwt.encode(claims, private_key, algorithm="RS256", headers={"kid": KID})
        with pytest.raises(OIDCValidationError):
            validate_id_token(token, jwks, issuer=ISSUER, audience=AUDIENCE, nonce="nonce-1")

    def test_unknown_kid_rejected(self, rsa_keypair, jwks):
        private_key, _ = rsa_keypair
        token = _make_token(private_key, kid="some-other-kid")
        with pytest.raises(OIDCValidationError):
            validate_id_token(token, jwks, issuer=ISSUER, audience=AUDIENCE, nonce="nonce-1")

    def test_algorithm_confusion_none_alg_rejected(self, rsa_keypair, jwks):
        """An attacker-crafted `alg: none` token must never validate, even
        though the signature check would trivially "pass" (there is none)."""
        header = jwt.utils.base64url_encode(json.dumps({"alg": "none", "typ": "JWT", "kid": KID}).encode()).decode()
        now = int(time.time())
        payload = jwt.utils.base64url_encode(
            json.dumps(
                {
                    "iss": ISSUER,
                    "aud": AUDIENCE,
                    "sub": "user-1",
                    "iat": now,
                    "exp": now + 300,
                }
            ).encode()
        ).decode()
        forged_token = f"{header}.{payload}."
        with pytest.raises(OIDCValidationError):
            validate_id_token(forged_token, jwks, issuer=ISSUER, audience=AUDIENCE, nonce="nonce-1")

    def test_algorithm_confusion_hs256_with_public_key_as_secret_rejected(self, rsa_keypair, jwks):
        """Classic RS256->HS256 confusion: an attacker who knows the IdP's
        PUBLIC key (it's public — anyone can fetch the JWKS) signs a forged
        token with HS256, using the public key's PEM bytes as the HMAC
        secret. If `validate_id_token` ever trusted the token header's own
        `alg` (instead of the algorithm declared by the matched JWK), this
        would verify: a naive `jwt.decode(token, key=rsa_public_key,
        algorithms=["HS256"])`-style check would happily HMAC-verify against
        the "secret" it was handed. Pinning the algorithm to the JWK's own
        (RS256, an asymmetric algorithm) forecloses this — HS256 is never in
        the allowed algorithms list, so PyJWT rejects it outright.

        The forged token is assembled by hand (rather than via `jwt.encode`)
        because PyJWT's *encoder* itself refuses to sign with a PEM-shaped
        HMAC key (`InvalidKeyError`) — that client-side guard exists to catch
        exactly this misuse, so it has to be bypassed to reproduce what an
        attacker's raw token bytes on the wire would actually look like, and
        confirm the *decoder* side independently rejects it too.
        """
        _, public_key = rsa_keypair
        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        now = int(time.time())
        forged_claims = {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": "user-1",
            "email": "attacker@example.com",
            "email_verified": True,
            "nonce": "nonce-1",
            "iat": now,
            "exp": now + 300,
        }
        header = jwt.utils.base64url_encode(json.dumps({"alg": "HS256", "typ": "JWT", "kid": KID}).encode()).decode()
        payload = jwt.utils.base64url_encode(json.dumps(forged_claims).encode()).decode()
        signing_input = f"{header}.{payload}".encode()
        signature = hmac.new(public_pem, signing_input, hashlib.sha256).digest()
        forged_token = f"{header}.{payload}.{jwt.utils.base64url_encode(signature).decode()}"

        with pytest.raises(OIDCValidationError):
            validate_id_token(forged_token, jwks, issuer=ISSUER, audience=AUDIENCE, nonce="nonce-1")

    def test_malformed_token_rejected(self, jwks):
        with pytest.raises(OIDCValidationError):
            validate_id_token("not-a-jwt", jwks, issuer=ISSUER, audience=AUDIENCE)

    def test_empty_jwks_rejected(self, rsa_keypair):
        private_key, _ = rsa_keypair
        token = _make_token(private_key)
        with pytest.raises(OIDCValidationError):
            validate_id_token(token, {"keys": []}, issuer=ISSUER, audience=AUDIENCE, nonce="nonce-1")


class TestParseDiscoveryDocument:
    def _document(self, **overrides):
        document = {
            "issuer": ISSUER,
            "authorization_endpoint": f"{ISSUER}/oauth2/authorize",
            "token_endpoint": f"{ISSUER}/oauth2/token",
            "userinfo_endpoint": f"{ISSUER}/oauth2/userinfo",
            "jwks_uri": f"{ISSUER}/.well-known/jwks.json",
        }
        document.update(overrides)
        return document

    def test_valid_document_returns_endpoints(self):
        parsed = parse_discovery_document(self._document(), ISSUER)
        assert parsed["authorization_endpoint"] == f"{ISSUER}/oauth2/authorize"
        assert parsed["token_endpoint"] == f"{ISSUER}/oauth2/token"
        assert parsed["userinfo_endpoint"] == f"{ISSUER}/oauth2/userinfo"
        assert parsed["jwks_uri"] == f"{ISSUER}/.well-known/jwks.json"

    @pytest.mark.parametrize(
        "missing_key",
        ["authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri"],
    )
    def test_missing_required_endpoint_rejected(self, missing_key):
        document = self._document()
        document[missing_key] = ""
        with pytest.raises(OIDCValidationError):
            parse_discovery_document(document, ISSUER)

    def test_issuer_mismatch_rejected(self):
        """A discovery document asserting a different issuer than the
        instance-configured OIDC_ISSUER must be rejected — otherwise a
        compromised/misconfigured discovery response could redirect the
        whole flow to attacker-controlled endpoints."""
        document = self._document(issuer="https://attacker.example.com")
        with pytest.raises(OIDCValidationError):
            parse_discovery_document(document, ISSUER)

    def test_non_dict_document_rejected(self):
        with pytest.raises(OIDCValidationError):
            parse_discovery_document(["not", "a", "dict"], ISSUER)

    @pytest.mark.parametrize("downgraded_key", ["jwks_uri", "token_endpoint"])
    def test_http_endpoint_rejected_when_issuer_is_https(self, downgraded_key):
        """A tampered/misconfigured discovery response that downgrades
        `jwks_uri` or `token_endpoint` to plaintext http — while the
        configured issuer is https — must be rejected. Otherwise TLS on the
        token exchange or JWKS fetch could be silently defeated even though
        the issuer itself, and the `iss` claim check, look secure."""
        document = self._document()
        document[downgraded_key] = document[downgraded_key].replace("https://", "http://")
        with pytest.raises(OIDCValidationError):
            parse_discovery_document(document, ISSUER)

    def test_http_endpoints_allowed_when_issuer_is_http(self):
        """An http issuer (local/dev IdP only) doesn't require https
        endpoints — only an https issuer does."""
        http_issuer = "http://idp.local"
        document = {
            "issuer": http_issuer,
            "authorization_endpoint": f"{http_issuer}/oauth2/authorize",
            "token_endpoint": f"{http_issuer}/oauth2/token",
            "userinfo_endpoint": f"{http_issuer}/oauth2/userinfo",
            "jwks_uri": f"{http_issuer}/.well-known/jwks.json",
        }
        parsed = parse_discovery_document(document, http_issuer)
        assert parsed["jwks_uri"] == f"{http_issuer}/.well-known/jwks.json"
