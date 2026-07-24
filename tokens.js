// ---------------------------------------------------------------------------
// Token helpers — everything about CREATING and VERIFYING JWTs lives here.
// ---------------------------------------------------------------------------

const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const {
  ACCESS_TOKEN_SECRET,
  REFRESH_TOKEN_SECRET,
  ACCESS_TOKEN_TTL,
  REFRESH_TOKEN_TTL,
} = require('./config');

// The ACCESS token carries the identity/claims the API needs on every request.
// It is signed with the access secret and expires quickly.
function signAccessToken(user) {
  return jwt.sign(
    { sub: user.id, username: user.username, jti: crypto.randomUUID() }, // claims
    ACCESS_TOKEN_SECRET,
    { expiresIn: ACCESS_TOKEN_TTL }
  );
}

// The REFRESH token's only job is to prove "this person logged in recently and
// hasn't logged out", so it can mint fresh access tokens. It carries minimal
// claims and is signed with a DIFFERENT secret.
//
// We embed the FAMILY id (`fam`) so that even after a token has been deleted
// from our store we can still tell which session family it belonged to — useful
// for revoking the family when a stale/stolen token shows up.
function signRefreshToken(user, familyId) {
  return jwt.sign(
    // `jti` is a unique id per token. Without it, two refresh tokens minted in
    // the same second (e.g. login then an immediate refresh) would be BYTE
    // IDENTICAL — same sub/fam/iat/exp — and collide in our store, breaking
    // rotation and reuse detection. The jti guarantees every token is unique.
    { sub: user.id, fam: familyId, jti: crypto.randomUUID() },
    REFRESH_TOKEN_SECRET,
    { expiresIn: REFRESH_TOKEN_TTL }
  );
}

// Throws if the token is invalid or expired. Callers catch and handle.
function verifyAccessToken(token) {
  return jwt.verify(token, ACCESS_TOKEN_SECRET);
}

function verifyRefreshToken(token) {
  return jwt.verify(token, REFRESH_TOKEN_SECRET);
}

module.exports = {
  signAccessToken,
  signRefreshToken,
  verifyAccessToken,
  verifyRefreshToken,
};
