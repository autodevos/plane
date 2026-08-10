# OIDC Connector — AutoDevOS fork of Plane

This fork of [Plane](https://github.com/makeplane/plane) (AGPL-3.0-only) adds a
generic **OpenID Connect** authentication connector so self-hosted Plane can do
SSO against any standards-compliant OIDC IdP. In our deployment the IdP is
**FusionAuth**, used as the multitenant identity provider across AutoDevOS.

This is a legitimate AGPL modification, not a license workaround: OIDC/SAML SSO
is entirely absent from Plane's Community (AGPL) edition and is not gated by
any license-check code path in `apps/api/plane/authentication/`. We mirrored
the structure of the existing `google.py` OAuth adapter and added a new
provider alongside it — no existing provider, license check, or entitlement
logic was touched. See `NOTICE` for the AGPL §13 source-offer statement.

## Provenance

|                         |                                                                                                          |
| ----------------------- | -------------------------------------------------------------------------------------------------------- |
| Upstream project        | `makeplane/plane`                                                                                        |
| **Pinned upstream tag** | **`v1.4.1`**                                                                                             |
| Fork                    | `autodevos/plane`                                                                                        |
| Branch                  | `preview` (the OIDC patch was merged here; `preview` is the maintained patched branch we build + rebase) |
| License                 | AGPL-3.0-only (unmodified `LICENSE.txt`; our additions are AGPL-3.0-only too)                            |

## What was added

Backend (`apps/api/plane/authentication/`):

- `provider/oauth/oidc.py` — `OIDCOAuthProvider(OauthAdapter)`, mirrors
  `provider/oauth/google.py`. Resolves `authorize`/`token`/`userinfo`/`jwks`
  endpoints from OIDC discovery (`{issuer}/.well-known/openid-configuration`,
  cached). Validates the discovery URL scheme (`https://` only) before
  fetching.
- `utils/oidc.py` — `id_token` validation: signature verified against the
  IdP's JWKS, plus `iss`, `aud`, `exp`, and `nonce` checks. Fails closed if the
  nonce is missing or doesn't match. Requires a verified email
  (`email_verified`) before an account is created or matched — mirrors the
  `google.py` guard for CVE GHSA-7j95-vh8g-f365.
- `views/app/oidc.py` — initiate + callback views, mirroring
  `views/app/google.py`.
- `urls.py` — new OIDC routes.
- `adapter/error.py` — new error codes for OIDC-specific failure modes,
  appended to the existing enum (no existing codes changed).
- `license/api/views/instance.py`, `utils/instance_config_variables/core.py`
  — new instance-config keys, wired the same way as the existing Google
  keys (env-seeded, DB-backed, encrypted where secret).

Frontend:

- `packages/ui` OAuth button gets an OIDC variant (configurable label, e.g.
  "Sign in with AutoDevOS").
- `apps/web` and `apps/admin` auth-root components show the OIDC button when
  enabled. `apps/space` explicitly does **not** offer OIDC sign-in on the
  public Space app (see commit `4c2fca12fb`) — Space is meant for
  unauthenticated/public project views, not tenant SSO.
- `apps/admin` god-mode gets an OIDC settings panel (issuer / client id /
  secret / scopes / enable toggle), for ops visibility. This is secondary to
  the env-based config below — env always wins for GitOps-managed
  deployments.

## New configuration keys

All four are read via Plane's existing `get_configuration_value` /
instance-config mechanism — the same pattern as `GOOGLE_CLIENT_ID` etc. — so
they can be set purely through environment variables (GitOps-friendly) and
also appear (read/write) in the god-mode instance-admin UI.

| Key                  | Required         | Default                | Notes                                                                                                                                        |
| -------------------- | ---------------- | ---------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| `IS_OIDC_ENABLED`    | no               | `0`                    | Set to `1` to enable the OIDC provider. Provider is disabled by default even if the other keys are set.                                      |
| `OIDC_ISSUER`        | yes (if enabled) | —                      | Base issuer URL, e.g. `https://auth.example.com`. Must be `https://`; discovery is fetched from `{issuer}/.well-known/openid-configuration`. |
| `OIDC_CLIENT_ID`     | yes (if enabled) | —                      | OAuth client id registered with the IdP.                                                                                                     |
| `OIDC_CLIENT_SECRET` | yes (if enabled) | —                      | OAuth client secret. Treat as a secret (k8s Secret / vault), never committed or logged.                                                      |
| `OIDC_SCOPES`        | no               | `openid email profile` | Space-separated scopes requested at authorize time.                                                                                          |

If `IS_OIDC_ENABLED` is not `1`, or any of issuer/client-id/client-secret is
missing, the provider self-disables (no OIDC button, callback returns
`OAUTH_NOT_CONFIGURED`) — it does not fall back to an insecure default.

## Rebase-on-upstream procedure

We pin to an upstream **tag** (not `preview`/`main`) to keep the base stable.
When upstream ships a new release we want to pick up:

```bash
# 1. Add the upstream remote once (skip if already present)
git remote add upstream https://github.com/makeplane/plane.git
git fetch upstream --tags

# 2. Confirm the new tag exists and look at what changed since our current pin
git fetch upstream tag v1.5.0        # replace with the target tag
git log v1.4.1..v1.5.0 --oneline -- apps/api/plane/authentication/ | less

# 3. Rebase our patched branch (preview — it carries the merged OIDC commit) onto the new tag
git checkout preview
git rebase v1.5.0
#   Expect conflicts only in files we touched (see NOTICE's file list above),
#   concentrated in apps/api/plane/authentication/{urls.py,adapter/error.py,
#   adapter/oauth.py} and the auth-root/oauth-button frontend files, since
#   those are shared touch points with upstream's own OAuth work.

# 4. Resolve conflicts, keeping BOTH upstream's changes and our OIDC additions
#    (never drop upstream security fixes to keep our patch "clean").
git rebase --continue

# 5. Run the test suite for the touched areas
cd apps/api && python manage.py test plane.tests.unit.authentication.test_oidc
cd apps/api && python manage.py test plane.tests.contract.app.test_oidc_authentication

# 6. Update the pin in this file and in NOTICE, then rebuild the image
#    (see scripts/build-oidc-image.sh) and re-verify the OIDC login flow
#    against one test org before deploying.

# 7. Force-push the rebased branch (preview is the long-lived patched branch we own;
#    force-with-lease, not force) and re-tag the image with the new upstream
#    version, e.g. localhost:32000/maestro/plane-aio:oidc-v1.5.0
git push --force-with-lease origin preview
```

Because the patch is small and self-contained (one provider file, one utils
file, one view, a handful of config/frontend touch points — see NOTICE), the
expected rebase cost per upstream bump is low unless upstream refactors the
OAuth adapter base class itself, in which case `oidc.py` needs matching
updates (mirror whatever changes land in `google.py`).

## Building the image

See `scripts/build-oidc-image.sh` and the "AIO build path" section below for
the full recipe, including the deliberate divergence from Plane's stock AIO
Dockerfile (which pulls prebuilt images from Docker Hub and therefore would
**not** include our changes if built unmodified).

## AIO build path (how the official image is normally built, and why it doesn't "just work" for a fork)

Plane's official all-in-one image build lives at
`deployments/aio/community/`:

- `deployments/aio/community/Dockerfile` — the stock AIO Dockerfile. Its
  first stage does **not** build Plane from source. It does:
  ```
  FROM makeplane/plane-frontend:${PLANE_VERSION} AS web-img
  FROM makeplane/plane-backend:${PLANE_VERSION} AS backend-img
  FROM makeplane/plane-space:${PLANE_VERSION} AS space-img
  FROM makeplane/plane-admin:${PLANE_VERSION} AS admin-img
  FROM makeplane/plane-live:${PLANE_VERSION} AS live-img
  FROM makeplane/plane-proxy:${PLANE_VERSION} AS proxy-img
  ```
  i.e. it **pulls Plane's own prebuilt per-service images from Docker Hub**
  and just repackages/copies their build output (nginx html dirs, the
  Django `/code` tree, the caddy binary, etc.) into one runner image. This is
  why `makeplane/plane-aio-community:stable` cannot contain our OIDC changes
  — those component images come straight from upstream's registry, built from
  upstream's unmodified source, not from this checkout.
- `deployments/aio/community/build.sh` — only prepares `dist/plane.env` and
  `dist/Caddyfile` (copied from `apps/proxy/Caddyfile.aio.ce`) and prints the
  `docker build` command for the stock Dockerfile above. It never builds a
  per-service image itself.

**To get our OIDC changes into an AIO-shaped image, we must build the six
per-service images from THIS fork's source first**, then point a modified AIO
Dockerfile at those local images instead of Docker Hub. Per-service
Dockerfiles and their build contexts (confirmed against `docker-compose.yml`):

| Service     | Dockerfile                    | Build context   | Produces (consumed by AIO Dockerfile)                                  |
| ----------- | ----------------------------- | --------------- | ---------------------------------------------------------------------- |
| backend/api | `apps/api/Dockerfile.api`     | `./apps/api`    | `/code`, `/usr/local/lib/python3.12/site-packages/`, `/usr/local/bin/` |
| web         | `apps/web/Dockerfile.web`     | `.` (repo root) | `/usr/share/nginx/html`                                                |
| admin       | `apps/admin/Dockerfile.admin` | `.` (repo root) | `/usr/share/nginx/html/god-mode`                                       |
| space       | `apps/space/Dockerfile.space` | `.` (repo root) | `/app` (build + node_modules under `apps/space`)                       |
| live        | `apps/live/Dockerfile.live`   | `.` (repo root) | `/app` (dist + node_modules under `apps/live`)                         |
| proxy       | `apps/proxy/Dockerfile.ce`    | `./apps/proxy`  | `/usr/bin/caddy`                                                       |

We added `deployments/aio/community/Dockerfile.oidc` — a copy of the stock
AIO Dockerfile with the six `FROM makeplane/plane-*:${PLANE_VERSION}` lines
replaced by `ARG`-configurable local image references (default tags
`plane-<service>-oidc:local`) so it assembles from images built in the table
above instead of Docker Hub. Everything below the image-loading stage
(runner assembly, supervisor, entrypoint) is untouched from upstream.

### psycopg-c / libpq build gap (Task 2's flagged concern)

`apps/api/requirements/base.txt` pins `psycopg-c==3.3.4`, which compiles a C
extension against `libpq` and needs `pg_config` on `PATH` at `pip install`
time. **`apps/api/Dockerfile.api` already handles this correctly** — it
installs `postgresql-dev` (which provides `pg_config` on Alpine) plus
`gcc`/`g++`/`cargo`/`make`/`libc-dev`/`linux-headers` as a `.build-deps`
virtual package before `pip install -r requirements.txt`, then `apk del
.build-deps` afterward to keep the runtime image slim (the runtime `libpq`
shared lib, without `-dev`, is installed separately at the top of the file).
This matches how the official `makeplane/plane-backend` image is built, so
**no changes were needed** to `Dockerfile.api` for this fork — we verified it
builds (see "Verification" below). If a future upstream bump drops one of
these build-deps packages, `pip install` will fail with a `pg_config: not
found` or missing-header error during the `psycopg-c` build step; the fix is
to re-add the missing package to the `.build-deps` list.

## Verification

We built the `api` image from this fork to confirm the OIDC backend changes
and the `psycopg-c`/`libpq` toolchain both work:

```bash
docker build -f apps/api/Dockerfile.api -t plane-backend-oidc:verify ./apps/api
```

See the commit this file ships with for the actual result (pass/fail and
why) — a full AIO build (6 image builds + repackaging) is heavy and is meant
to run on the stage VM via `scripts/build-oidc-image.sh`, not in this
verification pass.
