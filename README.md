# auth.myglobal.site deployment

This repo is for deploying the `liquid-auth` service at `https://auth.myglobal.site` behind Docker and a reverse proxy (aaPanel/Nginx). No secrets are stored here; use `.env` on the server.

## Prerequisites
- Docker + docker compose
- A DNS A/AAAA record for `auth.myglobal.site` pointing to your server
- TLS cert via aaPanel (Let's Encrypt) and a reverse proxy to the container

## Repo layout
- `docker-compose.yml` — runs liquid-auth + Mongo + Redis
- `.env.example` — copy to `.env` and fill in (do not commit real values)
- `liquid-auth/` — add the upstream code here (submodule or clone)

## Set up the code
Choose one:
- Submodule (recommended): `git submodule add https://github.com/pinche-gordo/liquid-auth.git liquid-auth`
- Or clone: `git clone https://github.com/pinche-gordo/liquid-auth.git liquid-auth`

## Configure environment
1) Copy `.env.example` to `.env`.
2) Set `HOSTNAME=auth.myglobal.site` and `ORIGIN=https://auth.myglobal.site`.
3) Set DB credentials and any other overrides (SENTRY_DNS, Redis password, etc.).
4) Set `CORS_ALLOWED_ORIGINS` to a comma-separated list of frontend URLs that may call LiquidAuth (defaults to `ORIGIN` if unset).

## Run locally
```bash
docker compose up -d --build
```
Service listens on port `3000` by default.

## Deploy on server (aaPanel)
1) Clone this repo on the server and add the `liquid-auth` submodule/clone.
2) Add/adjust the `.env` file (secrets stay on the server).
3) `docker compose up -d --build`
4) In aaPanel, create a site for `auth.myglobal.site` with HTTPS and reverse-proxy traffic to `http://127.0.0.1:3000`.

## Notes
- Keep `.env` out of Git; only `.env.example` is tracked.
- For other domains, change `HOSTNAME`/`ORIGIN` and your reverse-proxy target.
- If you need docs/ngrok, use the upstream `docker-compose.yml` in `liquid-auth` instead of this trimmed production stack.

## WebAuthn sign-in smoke test
Use the scripted flow in `scripts/webauthn-signin.mjs` anytime you change Docker/env settings to make sure the LiquidAuth sign-on path still works end-to-end.

1. Ensure `docker compose ps` shows the stack running and healthy.
2. From the repo root run:
   ```bash
   node scripts/webauthn-signin.mjs
   ```
   (Optional) override the target URL with `LIQUID_AUTH_URL=http://127.0.0.1:13100`.

What the script does:
- Seeds Mongo (via `docker exec auth-mongo mongosh …`) with a disposable wallet + credential.
- Calls `POST /assertion/request/:credId`, captures the issued cookie, and crafts a valid WebAuthn assertion.
- Posts the assertion to `POST /assertion/response` and prints the API result.
- Cleans up the temporary user and session documents, even on failure.

If the script exits with a non-zero status, inspect the logged step that failed—most issues are either the stack being down or Redis/Mongo credentials not matching `.env`.
