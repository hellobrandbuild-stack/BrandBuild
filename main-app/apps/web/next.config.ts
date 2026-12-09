import type { NextConfig } from "next";

// Local verification build: the Rust API serves auth under /auth and the rest
// of its surface under /v1, while the web client calls /v1/auth/* and expects
// unwrapped view models. The /v1/web/* adapter in the backend (src/web_api.rs)
// returns those shapes from real tenant rows, so same-origin rewrites bridge
// path names only. Nothing is mocked here.
const API_ORIGIN = process.env.BACKEND_ORIGIN ?? "http://127.0.0.1:3000";

const nextConfig: NextConfig = {
  turbopack: {
    root: process.cwd(),
  },
  allowedDevOrigins: ["127.0.0.1", "localhost"],
  async rewrites() {
    return [
      { source: "/v1/auth/session", destination: `${API_ORIGIN}/v1/web/session` },
      { source: "/v1/auth/logout", destination: `${API_ORIGIN}/v1/web/logout` },
      { source: "/v1/auth/code", destination: `${API_ORIGIN}/auth/code/request` },
      { source: "/v1/auth/code/verify", destination: `${API_ORIGIN}/auth/code/verify` },
      { source: "/v1/auth/:path*", destination: `${API_ORIGIN}/auth/:path*` },
      { source: "/v1/analytics/home", destination: `${API_ORIGIN}/v1/web/analytics/home` },
      { source: "/v1/analytics/history", destination: `${API_ORIGIN}/v1/web/analytics/history` },
      { source: "/v1/brand", destination: `${API_ORIGIN}/v1/web/brand` },
      { source: "/v1/posts", destination: `${API_ORIGIN}/v1/web/posts` },
      { source: "/v1/accounts", destination: `${API_ORIGIN}/v1/web/accounts` },
      { source: "/v1/platforms", destination: `${API_ORIGIN}/v1/web/platforms` },
      { source: "/v1/onboarding/:step", destination: `${API_ORIGIN}/v1/web/onboarding/:step` },
      { source: "/v1/onboarding", destination: `${API_ORIGIN}/v1/web/onboarding` },
      { source: "/v1/drafts", destination: `${API_ORIGIN}/v1/web/drafts` },
      { source: "/v1/approvals", destination: `${API_ORIGIN}/v1/web/approvals` },
      { source: "/v1/:path*", destination: `${API_ORIGIN}/v1/:path*` },
    ];
  },
};

export default nextConfig;
