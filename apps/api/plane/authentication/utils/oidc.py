# Copyright (c) 2023-present Plane Software, Inc. and contributors
# SPDX-License-Identifier: AGPL-3.0-only
# See the LICENSE file for details.

"""
Pure, network-free helpers for OIDC discovery-document parsing and id_token
validation.

Deliberately kept separate from ``OIDCOAuthProvider``
(``plane.authentication.provider.oauth.oidc``) — which owns the network calls
(discovery/JWKS fetch, token exchange, userinfo) and instance-config lookup —
so the security-critical validation logic (signature, issuer, audience,
expiry and nonce checks) can be unit tested in isolation, without a live IdP,
Postgres or Redis.

Every failure path here raises :class:`OIDCValidationError`. Callers MUST
treat this fail-closed: any validation error means the id_token is untrusted
and no account may be created or logged in (mirrors the verified-email guard
in ``provider/oauth/google.py`` that fixed GHSA-7j95-vh8g-f365).
"""

# Python imports
from urllib.parse import urlparse

# Third party imports
import jwt
from jwt import PyJWK

REQUIRED_DISCOVERY_KEYS = (
    "authorization_endpoint",
    "token_endpoint",
    "userinfo_endpoint",
    "jwks_uri",
)


class OIDCValidationError(Exception):
    """Raised for any problem with a discovery document, JWKS, or id_token."""


def parse_discovery_document(document, issuer):
    """Validate the shape of an OIDC discovery document and pull out the
    endpoints we need.

    Raises ``OIDCValidationError`` if the document is malformed, missing a
    required endpoint, or asserts an ``issuer`` that doesn't match the
    instance-configured ``OIDC_ISSUER`` (a mismatch here would let a
    compromised/misconfigured discovery response redirect the whole flow to
    an attacker-controlled authorization/token/userinfo/JWKS endpoint).
    """
    if not isinstance(document, dict):
        raise OIDCValidationError("Discovery document is not a JSON object")

    for key in REQUIRED_DISCOVERY_KEYS:
        value = document.get(key)
        if not value or not isinstance(value, str):
            raise OIDCValidationError(f"Discovery document missing '{key}'")

    document_issuer = document.get("issuer")
    if document_issuer and document_issuer != issuer:
        raise OIDCValidationError("Discovery document issuer does not match configured OIDC_ISSUER")

    # If the configured issuer is https, every endpoint the document hands us
    # MUST also be https. Without this, a tampered or misconfigured discovery
    # response could downgrade the token exchange and/or JWKS fetch to
    # plaintext HTTP — defeating TLS even though the issuer itself, and the
    # `iss` check above, look secure. (An http issuer is only ever used for
    # local/dev IdPs, so http endpoints are tolerated in that case.)
    if urlparse(issuer).scheme == "https":
        for key in REQUIRED_DISCOVERY_KEYS:
            if urlparse(document[key]).scheme != "https":
                raise OIDCValidationError(f"Discovery document endpoint '{key}' is not https (issuer is https)")

    return {key: document[key] for key in REQUIRED_DISCOVERY_KEYS}


def _find_jwk_for_kid(jwks, kid):
    if not isinstance(jwks, dict):
        return None
    keys = jwks.get("keys")
    if not isinstance(keys, list) or not keys:
        return None
    # If the token doesn't carry a `kid` (some IdPs omit it for a single-key
    # JWKS) fall back to the sole key; otherwise `kid` must match exactly.
    if kid is None:
        return keys[0] if len(keys) == 1 else None
    for key in keys:
        if key.get("kid") == kid:
            return key
    return None


def validate_id_token(id_token, jwks, issuer, audience, nonce=None, leeway=0):
    """Validate an OIDC ``id_token`` against the IdP JWKS and the expected
    ``iss``/``aud``/``nonce``.

    Returns the decoded claims dict on success.

    Raises ``OIDCValidationError`` on ANY failure: malformed token, unknown
    ``kid``, invalid JWK, bad signature, wrong ``iss``, wrong ``aud``,
    expired ``exp``, or a nonce that doesn't match the one issued at the
    start of the flow. The signing algorithm is pinned to the one declared by
    the matched JWK (never taken from the token's own header), which
    forecloses the classic RS256->HS256 algorithm-confusion attack.
    """
    try:
        unverified_header = jwt.get_unverified_header(id_token)
    except jwt.InvalidTokenError as e:
        raise OIDCValidationError(f"Malformed id_token header: {e}") from e

    kid = unverified_header.get("kid")
    jwk_dict = _find_jwk_for_kid(jwks, kid)
    if jwk_dict is None:
        raise OIDCValidationError("No matching JWKS key for id_token 'kid'")

    try:
        signing_key = PyJWK.from_dict(jwk_dict)
    except (jwt.InvalidKeyError, ValueError) as e:
        raise OIDCValidationError(f"Invalid JWKS key: {e}") from e

    algorithm = signing_key.algorithm_name
    if not algorithm:
        raise OIDCValidationError("JWKS key does not declare a usable signing algorithm")

    try:
        claims = jwt.decode(
            id_token,
            key=signing_key.key,
            algorithms=[algorithm],
            issuer=issuer,
            audience=audience,
            leeway=leeway,
            options={"require": ["exp", "iat", "iss", "aud"]},
        )
    except jwt.ExpiredSignatureError as e:
        raise OIDCValidationError(f"id_token expired: {e}") from e
    except jwt.InvalidIssuerError as e:
        raise OIDCValidationError(f"id_token issuer mismatch: {e}") from e
    except jwt.InvalidAudienceError as e:
        raise OIDCValidationError(f"id_token audience mismatch: {e}") from e
    except jwt.InvalidSignatureError as e:
        raise OIDCValidationError(f"id_token signature invalid: {e}") from e
    except jwt.PyJWTError as e:
        raise OIDCValidationError(f"id_token validation failed: {e}") from e

    if nonce is not None:
        token_nonce = claims.get("nonce")
        if not token_nonce or token_nonce != nonce:
            raise OIDCValidationError("id_token nonce mismatch")

    return claims
