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
    (auth)/               sign in, register, forgot and reset password
    (dashboard)/          the dashboard shell and its pages
  components/
    layout/               sidebar, top navigation, shell, session notice
    providers/            session, service health, toasts
    ui/                   buttons, cards, badges, inputs, dialogs, states
    assets/               asset table and dialogs
    auth/                 sign-in and registration forms
    settings/             profile, password, sessions, organization, members
  hooks/                  data-loading hooks
  lib/
    api/                  typed client and one module per API area
```

## What the interface shows

Every number on screen comes from the API. Where a capability does not exist
in the API yet, the page says so ("Coming soon", "No scan data available")
instead of showing placeholder results.

## Checks

```bash
npm run typecheck
npm run lint
npm run build
```
