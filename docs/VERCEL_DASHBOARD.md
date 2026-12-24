# Vercel dashboard deployment

The Vercel project `scythe-dashboard` serves the existing dashboard at
`/dashboard/components/dashboard.html`. The build publishes only the dashboard
assets and keeps the same URLs as the Docker deployment.

For a Git-backed deployment, set the Vercel project root to `dashboard` and
use the settings in `dashboard/vercel.json`. The initial staged CLI deployment
used an isolated copy of the dashboard to avoid uploading research data,
Docker configuration, or local credentials. The public dashboard is at
[scythe-dashboard-ashen.vercel.app](https://scythe-dashboard-ashen.vercel.app/).

## Connect the staging backend

1. Choose a stable HTTPS hostname for the Docker stack and confirm the Nginx
   health endpoint responds there. The API, workers, databases, and browser
   scanner run on that host.
2. Add a Vercel external rewrite from `/api/:path*` to
   `https://<staging-backend>/api/:path*`. Keep the dashboard and browser API
   requests on the same origin. Verify authenticated requests, redirects,
   cookies, representative uploads, private-response cache controls, and
   forwarded client IP handling through the Vercel deployment. See [Vercel's
   external rewrite documentation](https://vercel.com/docs/routing/rewrites#rewrites-to-external-origins).
3. With that rewrite in place, use the stable dashboard hostname for the
   Google sign-in and Gmail callback URLs, and keep the OAuth credentials in
   the Docker backend environment. Use a dedicated test mailbox and follow
   [the Google setup guide](GOOGLE_MAILBOX_SETUP.md).
4. Point the extension at the tested staging backend for WebSocket and scan
   traffic and verify its dashboard origin handoff before distributing it.

Until the backend is connected, the Vercel deployment serves the UI only.
