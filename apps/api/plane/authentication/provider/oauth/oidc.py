# Copyright (c) 2023-present Plane Software, Inc. and contributors
# SPDX-License-Identifier: AGPL-3.0-only
# See the LICENSE file for details.

# Python imports
import os
from datetime import datetime
from urllib.parse import urlencode, urlparse

import pytz
import requests

# Django imports
from django.core.cache import cache

# Module imports
from plane.authentication.adapter.error import (
    AUTHENTICATION_ERROR_CODES,
    AuthenticationException,
)
from plane.authentication.adapter.oauth import OauthAdapter
from plane.authentication.utils.oidc import (
    OIDCValidationError,
    parse_discovery_document,
    validate_id_token,
)
from plane.license.utils.instance_value import get_configuration_value

# Discovery documents rotate rarely; cache generously to avoid a round trip to
# the IdP on every login.
DISCOVERY_CACHE_TTL = 60 * 60
# JWKS can rotate on key compromise/rollover — cache for a shorter window so a
# revoked key doesn't stay trusted for long after the IdP publishes a new set.
JWKS_CACHE_TTL = 10 * 60


class OIDCOAuthProvider(OauthAdapter):
    """Generic OIDC provider (e.g. FusionAuth) — absent from OSS Plane.

    Mirrors ``GoogleOAuthProvider`` for structure. The endpoints are not
    hardcoded (there is no single "OIDC" host): they are resolved at runtime
    from the IdP's discovery document (``{issuer}/.well-known/openid-configuration``),
    and the returned ``id_token`` is verified against the IdP's JWKS before
    any identity is trusted — see ``plane.authentication.utils.oidc`` for the
    validation logic.
    """

    provider = "oidc"
    default_scope = "openid email profile"

    def __init__(self, request, code=None, state=None, callback=None, nonce=None):
        (
            OIDC_ISSUER,
            OIDC_CLIENT_ID,
            OIDC_CLIENT_SECRET,
            OIDC_SCOPES,
            IS_OIDC_ENABLED,
        ) = get_configuration_value(
            [
                {"key": "OIDC_ISSUER", "default": os.environ.get("OIDC_ISSUER")},
                {"key": "OIDC_CLIENT_ID", "default": os.environ.get("OIDC_CLIENT_ID")},
                {
                    "key": "OIDC_CLIENT_SECRET",
                    "default": os.environ.get("OIDC_CLIENT_SECRET"),
                },
                {
                    "key": "OIDC_SCOPES",
                    "default": os.environ.get("OIDC_SCOPES", self.default_scope),
                },
                {
                    "key": "IS_OIDC_ENABLED",
                    "default": os.environ.get("IS_OIDC_ENABLED", "0"),
                },
            ]
        )

        # Fail closed unless explicitly enabled AND fully configured — an
        # OIDC_ISSUER left over from a disabled/half-configured setup must
        # never silently activate the provider.
        if IS_OIDC_ENABLED != "1" or not (OIDC_ISSUER and OIDC_CLIENT_ID and OIDC_CLIENT_SECRET):
            raise AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["OIDC_NOT_CONFIGURED"],
                error_message="OIDC_NOT_CONFIGURED",
            )

        # Enforce scheme like gitea.py's GITEA_HOST handling; don't echo the
        # bad value back in the error (avoid leaking configuration details).
        parsed_issuer = urlparse(OIDC_ISSUER)
        if parsed_issuer.scheme not in ("https", "http") or not parsed_issuer.netloc:
            raise AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["OIDC_NOT_CONFIGURED"],
                error_message="OIDC_NOT_CONFIGURED",
            )

        self.issuer = OIDC_ISSUER.rstrip("/")
        client_id = OIDC_CLIENT_ID
        client_secret = OIDC_CLIENT_SECRET
        self.nonce = nonce

        self.scope = (OIDC_SCOPES or self.default_scope).strip()
        # `openid` is what makes this an OIDC request (vs. plain OAuth2) and
        # is what causes the IdP to return an id_token — never let instance
        # config accidentally drop it.
        if "openid" not in self.scope.split():
            self.scope = f"openid {self.scope}".strip()

        try:
            discovery = self.get_discovery_document()
        except OIDCValidationError:
            self.logger.warning("Failed to resolve OIDC discovery document")
            raise AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["OIDC_DISCOVERY_FAILED"],
                error_message="OIDC_DISCOVERY_FAILED",
            )

        self.jwks_uri = discovery["jwks_uri"]
        authorization_endpoint = discovery["authorization_endpoint"]
        token_endpoint = discovery["token_endpoint"]
        userinfo_endpoint = discovery["userinfo_endpoint"]

        redirect_uri = f"""{"https" if request.is_secure() else "http"}://{request.get_host()}/auth/oidc/callback/"""
        url_params = {
            "client_id": client_id,
            "scope": self.scope,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "state": state,
        }
        if self.nonce:
            url_params["nonce"] = self.nonce
        auth_url = f"{authorization_endpoint}?{urlencode(url_params)}"

        super().__init__(
            request,
            self.provider,
            client_id,
            self.scope,
            redirect_uri,
            auth_url,
            token_endpoint,
            userinfo_endpoint,
            client_secret,
            code,
            callback=callback,
        )

    def get_discovery_document(self):
        cache_key = f"oidc_discovery_document:{self.issuer}"
        cached = cache.get(cache_key)
        if cached:
            return cached

        try:
            response = requests.get(f"{self.issuer}/.well-known/openid-configuration", timeout=10)
            response.raise_for_status()
            document = response.json()
        except (requests.RequestException, ValueError) as e:
            raise OIDCValidationError(f"Failed to fetch OIDC discovery document: {e}") from e

        parsed = parse_discovery_document(document, self.issuer)
        cache.set(cache_key, parsed, DISCOVERY_CACHE_TTL)
        return parsed

    def get_jwks(self):
        cache_key = f"oidc_jwks:{self.jwks_uri}"
        cached = cache.get(cache_key)
        if cached:
            return cached

        try:
            response = requests.get(self.jwks_uri, timeout=10)
            response.raise_for_status()
            jwks = response.json()
        except (requests.RequestException, ValueError) as e:
            raise OIDCValidationError(f"Failed to fetch OIDC JWKS: {e}") from e

        cache.set(cache_key, jwks, JWKS_CACHE_TTL)
        return jwks

    def set_token_data(self):
        data = {
            "code": self.code,
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "redirect_uri": self.redirect_uri,
            "grant_type": "authorization_code",
        }
        token_response = self.get_user_token(data=data)

        id_token = token_response.get("id_token")
        if not id_token:
            self.logger.warning("OIDC token response did not include an id_token")
            raise AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["OIDC_INVALID_ID_TOKEN"],
                error_message="OIDC_INVALID_ID_TOKEN",
            )

        # Security gate: signature (against IdP JWKS) + iss + aud + exp +
        # nonce. ANY failure here raises — no account is created or updated
        # from an id_token we cannot fully verify.
        try:
            jwks = self.get_jwks()
            claims = validate_id_token(
                id_token=id_token,
                jwks=jwks,
                issuer=self.issuer,
                audience=self.client_id,
                nonce=self.nonce,
            )
        except OIDCValidationError:
            self.logger.warning("OIDC id_token failed validation")
            raise AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["OIDC_INVALID_ID_TOKEN"],
                error_message="OIDC_INVALID_ID_TOKEN",
            )

        self.id_token_claims = claims
        super().set_token_data(
            {
                "access_token": token_response.get("access_token"),
                "refresh_token": token_response.get("refresh_token", None),
                "access_token_expired_at": (
                    datetime.fromtimestamp(token_response.get("expires_in"), tz=pytz.utc)
                    if token_response.get("expires_in")
                    else None
                ),
                "refresh_token_expired_at": (
                    datetime.fromtimestamp(token_response.get("refresh_token_expired_at"), tz=pytz.utc)
                    if token_response.get("refresh_token_expired_at")
                    else None
                ),
                "id_token": id_token,
            }
        )

    def set_user_data(self):
        user_info_response = self.get_user_response()
        claims = getattr(self, "id_token_claims", None) or {}

        # The id_token and userinfo response are two independent assertions
        # from the IdP about "who logged in" — if both carry a `sub`, they
        # must agree. This blocks a class of IdP/proxy misconfiguration where
        # the userinfo call could be tricked into describing a different
        # subject than the one the id_token was issued for.
        token_sub = claims.get("sub")
        userinfo_sub = user_info_response.get("sub")
        if token_sub and userinfo_sub and token_sub != userinfo_sub:
            self.logger.warning("OIDC id_token 'sub' does not match userinfo 'sub'")
            raise AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["OIDC_INVALID_ID_TOKEN"],
                error_message="OIDC_INVALID_ID_TOKEN",
            )

        # Verified-email only — same guard as google.py (GHSA-7j95-vh8g-f365):
        # an attacker-controlled/misconfigured IdP could otherwise assert any
        # email to match — and take over — an existing account. Fail closed:
        # absent claim is treated the same as `email_verified=False`. Prefer
        # userinfo (the identity source of record here) but also accept the
        # id_token's own claim if userinfo omits it.
        email_verified = user_info_response.get("email_verified")
        if email_verified is None:
            email_verified = claims.get("email_verified")
        if email_verified is not True:
            raise AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["OAUTH_PROVIDER_UNVERIFIED_EMAIL"],
                error_message="OAUTH_PROVIDER_UNVERIFIED_EMAIL",
            )

        email = user_info_response.get("email") or claims.get("email")
        provider_id = userinfo_sub or token_sub

        user_data = {
            "email": email,
            "user": {
                "avatar": user_info_response.get("picture"),
                "first_name": user_info_response.get("given_name"),
                "last_name": user_info_response.get("family_name"),
                "provider_id": provider_id,
                "is_password_autoset": True,
            },
        }
        super().set_user_data(user_data)
