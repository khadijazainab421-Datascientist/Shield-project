import type { NextConfig } from "next";

// The API is reached through this server, never from the browser directly:
// `/api/*` and `/health/*` are rewritten to the backend, so the browser only
// ever talks to this origin (no CORS, and the session cookie stays first-party).
const backend = process.env.BACKEND_URL ?? "http://127.0.0.1:8000";

// Who may embed the app. The default is the app itself; a preview pane is
// named explicitly through PREVIEW_FRAME_ANCESTORS (for example
// "https://app.example.com"). `X-Frame-Options: SAMEORIGIN` stays in place for
// browsers that do not understand `frame-ancestors`.
const frameAncestors = process.env.PREVIEW_FRAME_ANCESTORS?.trim() || "'self'";

// Hostnames the development server answers for. Local names are always
// allowed; PREVIEW_HOST adds the public preview host (for example
// "3000-abc123.e2b.app"). Without the right entry the dev server refuses its
// own hot-reload socket, which the client needs before it hydrates.
const previewHosts = [
  "localhost",
  "127.0.0.1",
  ...(process.env.PREVIEW_HOST ?? "")
    .split(",")
    .map((host) => host.trim())
    .filter(Boolean),
];

const nextConfig: NextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  // The container image runs the self-contained server; `npm start` does not.
  output: process.env.NEXT_OUTPUT === "standalone" ? "standalone" : undefined,
  // The dev-tools badge overlaps the sidebar in the preview.
  devIndicators: false,
  allowedDevOrigins: previewHosts,
  async rewrites() {
    return [
      { source: "/api/:path*", destination: `${backend}/api/:path*` },
      { source: "/health/:path*", destination: `${backend}/health/:path*` },
    ];
  },
  async headers() {
    return [
      {
        source: "/(.*)",
        headers: [
          { key: "Content-Security-Policy", value: `frame-ancestors ${frameAncestors}` },
          { key: "X-Frame-Options", value: "SAMEORIGIN" },
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
        ],
      },
    ];
  },
};

export default nextConfig;
