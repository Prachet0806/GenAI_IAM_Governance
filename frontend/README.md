# Frontend

A Next.js app for reviewers, admins, auditors, operators, agent owners and governance analysts. Its server holds the access token and forwards allowed requests to the API, which decides every permission. See [API and roles](../docs/frontend-api-contract.md).

After sign-in, people land on the first workspace they can use, in this order: reviews, campaigns, remediation, audit, operations, Blueprints, agents, access paths, certification. Agent owners without a role land on agents. Everyone else sees access denied or, with unified governance on, their own identity links.

## Local development

You need Node.js 22, pnpm 11.25.0 and the root Python requirements.

1. In the root folder, run `python scripts/migrate.py`.
2. Set the API's `OIDC_ISSUER`, `OIDC_AUDIENCE`, `OIDC_JWKS_URL`, `OIDC_ACCOUNT_SCOPE_CLAIM` and role groups to match your identity provider.
3. Start the API:

   ```powershell
   uvicorn api.review_service:app --host 127.0.0.1 --port 8080
   ```

4. Copy `frontend/.env.example` to `frontend/.env.local` and fill in the `AUTH_*` values.
5. Register `http://localhost:3000/api/auth/callback/corporate-oidc` with the identity provider.
6. In `frontend`, run `pnpm install`, then `pnpm dev`.

No identity provider? The [demo](../README.md#unified-governance-off-by-default) brings its own sign-in.

To assign reviewers locally without a directory, set `OIDC_ALLOW_UNVERIFIED_REVIEWER_ASSIGNMENTS=true`. It works only with `APP_ENV=development`.

For containers, use the [full local stack](../README.md#quickstart). `docker compose down -v` deletes its database.

An open tab checks the sign-in every 45 seconds, so the session is renewed before the access token runs out.

## Checks

```powershell
pnpm typecheck
pnpm lint
pnpm test
pnpm build
pnpm test:e2e
```

`pnpm test:e2e` needs Chromium (`pnpm exec playwright install chromium`) and the Python requirements. Set `PYTHON` if `python` is another interpreter.

- `workspaces.spec.ts` covers the main roles with a test session and **mocked** API replies.
- `governance.spec.ts` runs the governance screens against the **real** API on demo data, including a sign-in through a test OIDC provider.

Both check accessibility with Axe. Neither proves that a real identity provider, real AWS, a worker or a screen reader works.

After an API change, run `pnpm api:types` and commit the result. CI fails if it is out of date.
