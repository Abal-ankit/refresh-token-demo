// ---------------------------------------------------------------------------
// Central configuration for the demo.
//
// In a real app these secrets would come from environment variables and would
// be long, random strings. They are hard-coded here only to keep the demo
// self-contained and easy to run.
// ---------------------------------------------------------------------------

module.exports = {
  PORT: process.env.PORT || 3000,

  // Two SEPARATE secrets: one for signing access tokens, one for refresh
  // tokens. Using different secrets means a leaked access-token secret cannot
  // be used to forge refresh tokens (and vice-versa).
  ACCESS_TOKEN_SECRET: process.env.ACCESS_TOKEN_SECRET || 'dev-access-secret-change-me',
  REFRESH_TOKEN_SECRET: process.env.REFRESH_TOKEN_SECRET || 'dev-refresh-secret-change-me',

  // Access tokens are SHORT lived. Kept very short here (15s) so you can watch
  // one expire during the demo. In production this is usually 5-15 minutes.
  ACCESS_TOKEN_TTL: '15s',

  // Refresh tokens are LONG lived. This is how long a user can stay logged in
  // without re-entering their password. In production: days to weeks.
  REFRESH_TOKEN_TTL: '7d',
};
