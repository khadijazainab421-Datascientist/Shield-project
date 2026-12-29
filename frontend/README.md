# CyberShield frontend

The web interface for the CyberShield API: Next.js, React, TypeScript and
Tailwind CSS.

## Run it

```bash
npm install
npm run dev      # http://localhost:3000 (bound to 0.0.0.0)
```

| Variable | Purpose |
| --- | --- |
| `BACKEND_URL` | Where this server proxies `/api/*` and `/health/*`. Server-side only. Default `http://127.0.0.1:8000`. |
| `PREVIEW_FRAME_ANCESTORS` | Origins allowed to embed the app (CSP `frame-ancestors`), separated by spaces. Empty means the app itself only. |
| `PREVIEW_HOST` | Public hostnames the development server answers for, separated by commas, for example `3000-abc123.e2b.app`. |

The browser talks only to this origin. The session and CSRF cookies set by the
API are therefore first-party, and no CORS configuration is needed on the API.

### Preview

The preview runs the production server:

```bash
PREVIEW_FRAME_ANCESTORS=https://arena.ai npm run build
npm start        # http://localhost:3000 (bound to 0.0.0.0)
```

- `next start` serves the headers and rewrites that were resolved when the
  build ran, so `BACKEND_URL` and `PREVIEW_FRAME_ANCESTORS` must be set for
  `npm run build`, not only for `npm start`.
- Set `PREVIEW_FRAME_ANCESTORS` to the exact origin of the page that embeds the
  preview. `X-Frame-Options: SAMEORIGIN` stays on every response; browsers that
  understand `frame-ancestors` follow the explicit origin instead.
- The API's session cookie is `SameSite=Lax`. A browser does not send it to a
  page embedded in another site, so inside the preview pane the console is
  signed out. Sign-in persists when the preview is opened in its own tab; the
  console says so on the sign-in page and whenever a session is dropped.
- `npm run dev` needs two things the production server does not: a hot-reload
  WebSocket that reaches the browser (without it the page never hydrates and
  reloads about every 40 seconds), and `PREVIEW_HOST` set to the public
  hostname (otherwise the dev server refuses that socket).

## Layout

```
src/
  app/                    routes (App Router)
    (auth)/               sign in, register, forgot and reset password, verify email
    (dashboard)/          the console shell and its pages
  components/
    layout/               sidebar, top navigation, notification bell, shell, session notice
    providers/            session, service health, toasts
    ui/                   buttons, cards, badges, inputs, dialogs, tables, states
    assets/               asset table, forms, dialogs, the asset page
    auth/                 sign-in, registration, password and verification forms
    dashboard/            overview cards and charts
    findings/             findings catalog, finding page, triage
    reports/              report list, report page, request dialog
    scans/                assessment list, assessment page, start dialog
    settings/             profile, password, sessions, organization, members, audit log
  hooks/                  data-loading hooks
  lib/
    api/                  typed client and one module per API area
  test/                   the test harness (API mock, session, fixtures)
e2e/                      browser tests (Playwright)
```

The tests live next to the code they cover, as `*.test.ts` and `*.test.tsx`.

## What the interface shows

Every number on screen comes from the API. Where a capability does not exist
in the API yet, the page says so ("Coming soon", "No scan data available")
instead of showing placeholder results.

The filters of the assessments and findings lists, and the tab and the
technology filter of an asset page, are in the URL: a filtered list can be
shared and survives a reload. A table sorts the rows of the page it shows; the
order between pages is the API's.

## Checks

```bash
npm run typecheck
npm run lint
npm test
npm run build
npm audit --omit=dev --audit-level=high
```

`npm test` runs the Vitest suite in jsdom, with the API mocked at `fetch`: no
server is needed.

## Browser tests

```bash
npx playwright install chromium   # once
npm run test:e2e
```

Playwright builds the console and starts the real API and Celery worker behind it
on a disposable PostgreSQL and Redis (`backend/tests/e2e/stack.py`; it needs
`backend/.venv` with `requirements-dev.txt`). Only the public internet is
replaced: a test publishes a DNS record or a website file by writing a file, and
the worker assesses local fixture sites. The specs are in `e2e/`.

- Ports 8000 and 3100 must be free, so stop the development API first, or set
  `E2E_API_PORT` and `E2E_PORT`. The suite never adopts a running API. A build
  made with another `E2E_API_PORT` proxies to that port: run `npm run build`
  again before `npm start`.
- `E2E_PYTHON` names another Python, and `E2E_CHROMIUM` an installed browser.
- PostgreSQL refuses to run as root. As root, set `CYBERSHIELD_TEST_ADMIN_URL`
  and `CYBERSHIELD_TEST_REDIS_URL` to an empty database and a Redis server, as CI
  does.
