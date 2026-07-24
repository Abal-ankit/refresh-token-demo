// ---------------------------------------------------------------------------
// Access Token + Refresh Token auth demo
//
// The flow this demonstrates:
//
//   1. POST /auth/register   -> create an account
//   2. POST /auth/login      -> get a short-lived ACCESS token + long-lived
//                               REFRESH token (refresh token set as an
//                               httpOnly cookie)
//   3. GET  /api/profile     -> a protected route; needs a valid access token
//   4. POST /auth/refresh    -> when the access token expires, trade the
//                               refresh token for a NEW access token
//                               (with rotation: the old refresh token dies)
//   5. POST /auth/logout     -> revoke the refresh token (server-side)
// ---------------------------------------------------------------------------

const path = require('path');
const express = require('express');
const cookieParser = require('cookie-parser');
const bcrypt = require('bcryptjs');

const { PORT } = require('./config');
const db = require('./db');
const {
  signAccessToken,
  signRefreshToken,
  verifyAccessToken,
  verifyRefreshToken,
} = require('./tokens');

const app = express();
app.use(express.json());
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public'))); // serves the demo UI

// Name of the cookie that carries the refresh token.
const REFRESH_COOKIE = 'refreshToken';

// Options used when we set the refresh-token cookie.
//
// WHY a cookie (and httpOnly)?
//   The refresh token is powerful and long-lived, so we keep it out of reach of
//   JavaScript (httpOnly) to reduce the damage an XSS attack could do. The
//   access token, by contrast, is short-lived and usually held in memory by the
//   frontend and sent in the Authorization header.
const refreshCookieOptions = {
  httpOnly: true,
  sameSite: 'strict',
  secure: false, // set true in production (HTTPS only)
  path: '/auth', // cookie is only sent to /auth/* routes
};

// --- helper: issue a fresh refresh token, store it, and set the cookie -------
// The token is added to `familyId`. On login you pass a brand-new family id; on
// rotation you pass the EXISTING family id so the new token joins the same
// session lineage.
function issueRefreshToken(res, user, familyId) {
  const refreshToken = signRefreshToken(user, familyId);
  db.refreshTokens.set(refreshToken, {
    userId: user.id,
    familyId,
    used: false,
    createdAt: Date.now(),
  });
  res.cookie(REFRESH_COOKIE, refreshToken, refreshCookieOptions);
  return refreshToken;
}

// ===========================================================================
//  Middleware: protect routes by requiring a valid ACCESS token
// ===========================================================================
function requireAuth(req, res, next) {
  // By convention the access token is sent as:  Authorization: Bearer <token>
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;

  if (!token) {
    return res.status(401).json({ error: 'Missing access token' });
  }

  try {
    const payload = verifyAccessToken(token);
    req.user = { id: payload.sub, username: payload.username };
    next();
  } catch (err) {
    // The most common case: the short-lived access token has expired.
    // The frontend should respond to a 401 here by calling /auth/refresh.
    const expired = err.name === 'TokenExpiredError';
    return res.status(401).json({
      error: expired ? 'Access token expired' : 'Invalid access token',
      code: expired ? 'TOKEN_EXPIRED' : 'TOKEN_INVALID',
    });
  }
}

// ===========================================================================
//  1. REGISTER
// ===========================================================================
app.post('/auth/register', async (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) {
    return res.status(400).json({ error: 'username and password are required' });
  }
  if (db.users.has(username)) {
    return res.status(409).json({ error: 'username already taken' });
  }

  // Never store raw passwords — hash them.
  const passwordHash = await bcrypt.hash(password, 10);
  const user = { id: db.nextUserId(), username, passwordHash };
  db.users.set(username, user);

  return res.status(201).json({ message: 'registered', username });
});

// ===========================================================================
//  2. LOGIN  -> returns access token (JSON) + refresh token (cookie)
// ===========================================================================
app.post('/auth/login', async (req, res) => {
  const { username, password } = req.body || {};
  const user = db.users.get(username);

  // Same generic error whether the user is missing or the password is wrong,
  // so we don't leak which usernames exist.
  const ok = user && (await bcrypt.compare(password, user.passwordHash));
  if (!ok) {
    return res.status(401).json({ error: 'invalid credentials' });
  }

  // One login = one brand-new family.
  const familyId = db.nextFamilyId();
  const accessToken = signAccessToken(user);
  const refreshToken = issueRefreshToken(res, user, familyId);

  return res.json({
    message: 'logged in',
    accessToken,
    // We also return the refresh token in the body ONLY so the demo UI can
    // display it for learning. In a real app it would live solely in the
    // httpOnly cookie and never be visible to JavaScript.
    refreshToken,
  });
});

// ===========================================================================
//  3. PROTECTED ROUTE
// ===========================================================================
app.get('/api/profile', requireAuth, (req, res) => {
  return res.json({
    message: `Hello ${req.user.username}! This data required a valid access token.`,
    user: req.user,
    serverTime: new Date().toISOString(),
  });
});

// ===========================================================================
//  4. REFRESH  -> rotate the refresh token + mint a new access token,
//                 with REFRESH-TOKEN REUSE DETECTION.
//
//  Rules:
//   - Each refresh token is SINGLE USE. Using it marks it `used` and issues a
//     new one in the same family.
//   - If a token that is already `used` is presented again, that means two
//     parties hold tokens from this family (the real user AND a thief). We
//     cannot tell which is which, so we REVOKE THE ENTIRE FAMILY. Both are
//     logged out; the real user simply logs in again, the thief is locked out.
// ===========================================================================
app.post('/auth/refresh', (req, res) => {
  // Normally the refresh token arrives automatically in the httpOnly cookie.
  // For the demo's "attacker replays a stolen token" button, we also accept a
  // `stolenToken` in the body — that simulates a thief on another machine who
  // has only the token string and none of the victim's cookies.
  const token = (req.body && req.body.stolenToken) || req.cookies[REFRESH_COOKIE];
  const isSimulatedTheft = !!(req.body && req.body.stolenToken);

  if (!token) {
    return res.status(401).json({ error: 'Missing refresh token' });
  }

  // (a) Signature valid and not expired?
  let payload;
  try {
    payload = verifyRefreshToken(token);
  } catch (err) {
    res.clearCookie(REFRESH_COOKIE, refreshCookieOptions);
    return res.status(401).json({ error: 'Refresh token invalid or expired', code: 'RT_INVALID' });
  }

  const record = db.refreshTokens.get(token);

  // (b) Valid signature but NOT in our store. It was deleted — because its
  // family was already revoked (logout, or a prior reuse-detection). Reject,
  // and revoke the family again for good measure.
  if (!record) {
    const killed = db.revokeFamily(payload.fam);
    if (!isSimulatedTheft) res.clearCookie(REFRESH_COOKIE, refreshCookieOptions);
    return res.status(401).json({
      error: 'Refresh token not recognized — session was revoked',
      code: 'RT_REVOKED',
      revokedTokens: killed,
    });
  }

  // (c) *** REUSE DETECTED *** This token was already rotated out but someone
  // is trying to use it again. Assume theft and nuke the whole family.
  if (record.used) {
    const killed = db.revokeFamily(record.familyId);
    if (!isSimulatedTheft) res.clearCookie(REFRESH_COOKIE, refreshCookieOptions);
    return res.status(401).json({
      error: 'Refresh token REUSE detected — entire session family revoked',
      code: 'RT_REUSE_DETECTED',
      revokedTokens: killed,
    });
  }

  const user = [...db.users.values()].find((u) => u.id === record.userId);
  if (!user) {
    db.revokeFamily(record.familyId);
    return res.status(401).json({ error: 'User no longer exists' });
  }

  // (d) Happy path: ROTATE. Mark the old token used (keep it so future reuse is
  // caught), then issue a new token in the SAME family + a new access token.
  record.used = true;
  const accessToken = signAccessToken(user);
  const newRefreshToken = issueRefreshToken(res, user, record.familyId);

  return res.json({
    message: 'token refreshed',
    accessToken,
    refreshToken: newRefreshToken, // shown for demo purposes only
  });
});

// ===========================================================================
//  5. LOGOUT  -> revoke the whole family (end the session everywhere)
// ===========================================================================
app.post('/auth/logout', (req, res) => {
  const token = req.cookies[REFRESH_COOKIE];
  if (token) {
    const record = db.refreshTokens.get(token);
    if (record) {
      db.revokeFamily(record.familyId);
    } else {
      // Token not in store (maybe already rotated); still try to revoke its
      // family via the id embedded in the JWT.
      try {
        const payload = verifyRefreshToken(token);
        db.revokeFamily(payload.fam);
      } catch { /* nothing we can do */ }
    }
  }
  res.clearCookie(REFRESH_COOKIE, refreshCookieOptions);
  return res.json({ message: 'logged out' });
});

// A tiny debug endpoint so the demo can show how many refresh tokens are
// currently stored server-side. Do NOT expose anything like this in prod.
app.get('/debug/sessions', (req, res) => {
  const all = [...db.refreshTokens.values()];
  res.json({
    storedRefreshTokens: all.length,
    activeUnused: all.filter((r) => !r.used).length,
  });
});

app.listen(PORT, () => {
  console.log(`\n  Refresh-token demo running at http://localhost:${PORT}\n`);
});
