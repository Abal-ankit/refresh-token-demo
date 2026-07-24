# Access Token + Refresh Token Demo

A tiny, heavily-commented Node.js/Express project that demonstrates how
**access tokens** and **refresh tokens** work together for authentication.

## The idea in one paragraph

When you log in, the server gives you **two** tokens:

- **Access token** — short-lived (15 seconds in this demo), sent on every API
  request in the `Authorization: Bearer <token>` header. It's a signed JWT, so
  the server verifies it without any database lookup. Because it's short-lived,
  a stolen one is only useful for a brief window.
- **Refresh token** — long-lived (7 days), stored in an `httpOnly` cookie. Its
  only job is to get you a **new** access token when the old one expires, so you
  don't have to log in again. It's tracked server-side so it can be revoked.

This gives you the best of both worlds: fast, stateless API checks **and** the
ability to log users out / revoke sessions.

This demo goes two steps further, to mirror a real app:

- **Silent refresh** — the browser client automatically refreshes the access
  token behind the scenes when it expires and retries the request, so the user
  never notices and never has to log in again mid-session.
- **Refresh-token rotation + reuse detection** — each refresh token is
  single-use and belongs to a session "family". If a stolen, already-used token
  is ever replayed, the server detects it and revokes the whole family.

## Run it

You need [Node.js](https://nodejs.org) 18+ installed.

```bash
cd refresh-token-demo
npm install
npm start
```

Then open **http://localhost:3000** and use the on-screen buttons.

## Demo 1 — silent refresh (the real-world flow)

1. Click **Register**, then **Login**.
2. Click **▶ Start app activity**. The page now pings the protected API every 4s.
3. Watch the log: every 15s the access token expires, but you'll see
   `access token expired → silently refreshing → retrying` — and the request
   still succeeds. **The user is never interrupted and never re-logs in.**
   That is exactly how production apps keep you signed in.

The magic is a small client-side wrapper (`authedFetch` in `public/index.html`):
on a `401 TOKEN_EXPIRED` it calls `/auth/refresh`, gets a new access token, and
replays the original request — all invisibly.

## Demo 2 — refresh-token theft detection

1. Login, then click **🥷 Steal current refresh token** (the attacker grabs a copy).
2. Let the token rotate: click **Refresh manually** once (or leave app activity
   running). Your refresh token is now a *new* one; the stolen copy is stale.
3. Click **Attacker replays stolen token**.
4. The server sees an already-used token → **reuse detected** → it revokes the
   entire session family. Both the attacker **and** you are logged out. Your
   next refresh fails with `RT_REVOKED`, forcing a fresh login.

The "stored RTs" counter shows tokens held server-side; watch it drop to 0 the
instant reuse is detected.

> Why can this catch the thief? Because refresh tokens are **single-use**. The
> real user and the thief can't both keep using the same lineage — whoever
> presents an already-rotated token second trips the alarm.

## Endpoints

| Method | Path             | Purpose                                             |
|--------|------------------|-----------------------------------------------------|
| POST   | `/auth/register` | Create an account (password is bcrypt-hashed)       |
| POST   | `/auth/login`    | Return an access token + set refresh-token cookie   |
| GET    | `/api/profile`   | Protected route — requires a valid access token     |
| POST   | `/auth/refresh`  | Rotate refresh token + issue new access token; detects reuse |
| POST   | `/auth/logout`   | Revoke the whole session family                     |

## Files

- `config.js` — secrets and token lifetimes (all commented)
- `tokens.js` — signing/verifying the two JWT types
- `db.js` — in-memory user + refresh-token stores
- `server.js` — the Express app and all endpoints
- `public/index.html` — the interactive browser demo

## Concepts this demonstrates

- **Why two tokens?** Short access token limits damage from theft; long refresh
  token keeps users logged in without re-entering passwords.
- **Stateless vs. stateful.** Access tokens are verified by signature only (no
  DB hit). Refresh tokens are kept in a server-side store so they can be revoked.
- **Silent refresh.** A client interceptor renews the access token on the fly,
  so short access-token lifetimes cost the user nothing.
- **Rotation + reuse detection.** Single-use refresh tokens grouped into a
  family; replaying a used one revokes the family (catches token theft).
- **Revocation / logout.** Deleting the family from the store ends the session;
  the access token still works until it expires (seconds later).
- **Unique `jti` per token.** Prevents two tokens minted in the same second from
  being byte-identical (which would break the store and reuse detection).
- **Security notes** (see comments): password hashing, httpOnly cookies,
  separate signing secrets, `sameSite`, and `secure` for HTTPS.

## For production (not done here, to keep it simple)

- Put secrets in environment variables; use long random values.
- Serve over HTTPS and set the cookie `secure: true`.
- Don't return the refresh token in the JSON body (the demo does this only so
  you can *see* it) — keep it exclusively in the httpOnly cookie.
- Persist users and refresh tokens in a real database / Redis, and expire old
  `used` tokens (this demo keeps them in memory forever).
- The silent-refresh here stores the access token in a JS variable; a real SPA
  typically keeps it in memory (not localStorage) to limit XSS exposure.
