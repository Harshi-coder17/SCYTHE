# Google sign-in and Gmail setup

Google sign-in and Gmail consent are separate flows. Existing email/password accounts continue to use their existing sign-in. An account with the same email address is never silently linked to a Google identity.

You can configure a Google Cloud project and test client before choosing a public host. For local testing on the existing HTTPS port, register these exact URIs:

- `https://localhost:8443/api/auth/google/callback`
- `https://localhost:8443/api/email/google/callback`

Use a browser that trusts the local development certificate. Keep the cloud app in Testing for a dedicated Gmail account. Configure a separate staging client when the public hostname is chosen.

## Staging

1. Use a trusted HTTPS deployment origin and a dedicated test mailbox. In Google Cloud, enable Gmail API, configure the OAuth consent screen and add your test account. Create an OAuth client of type **Web application**.
2. Register `https://<host>/api/auth/google/callback` and `https://<host>/api/email/google/callback` as exact authorized redirect URIs. If using a local HTTPS test origin, register that origin and its actual port separately.
3. Set `GOOGLE_OAUTH_CLIENT_ID`, `GOOGLE_OAUTH_CLIENT_SECRET`, `GOOGLE_AUTH_REDIRECT_URI`, `GOOGLE_GMAIL_REDIRECT_URI`, and `GOOGLE_TOKEN_ENCRYPTION_KEY` in the ignored service environment. Generate and escrow a separate Fernet key. Losing that key requires reconnecting the affected mailboxes.
4. Apply the Alembic migration on staging with a tested backup. Start the API, default worker and scheduler. Sign in with a dedicated new Google identity, then use **Connect Gmail** on the email page to consent separately to read-only access.
5. Deliver a harmless test message after connecting. Use **Sync now**, verify only the connected owner sees the resulting v10 investigation, then disconnect and check revocation. Check scheduler pickup, access-token refresh, expired history, duplicate messages, and missing credentials with a test mailbox. Existing messages before the initial history bookmark are outside this sync.

Manual `.eml` intake uses the same owner-scoped investigation and accepts `message/rfc822` up to 25 MiB. It can be used without Google credentials.

Gmail read-only is a restricted Google scope. Complete the applicable Google verification and security assessment before public access. See [Google's Gmail scope documentation](https://developers.google.com/workspace/gmail/api/auth/scopes).
