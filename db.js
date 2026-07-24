// ---------------------------------------------------------------------------
// In-memory "database".
//
// A real app would use PostgreSQL / MongoDB / Redis. To keep the demo runnable
// with zero setup, everything lives in memory and is wiped when the server
// restarts.
// ---------------------------------------------------------------------------

// users: username -> { id, username, passwordHash }
const users = new Map();

// Refresh-token store (the "session store").
//
// WHY store refresh tokens server-side?
//   Access tokens are stateless — we trust their signature and never look them
//   up. Refresh tokens are the opposite: we keep a record of every one so we
//   can REVOKE them and DETECT REUSE.
//
// Each refresh token belongs to a FAMILY. One login = one family. Every time a
// refresh token is rotated, the new token stays in the SAME family. This lets
// us treat a whole login session as a unit: if any token in the family is
// abused, we revoke the entire family at once.
//
// refreshTokens: tokenString -> { userId, familyId, used, createdAt }
//   used === true  means this token was already rotated out. It is kept around
//   ON PURPOSE so that if it is ever presented again we can detect the reuse.
const refreshTokens = new Map();

let nextUserId = 1;
let nextFamilyId = 1;

module.exports = {
  users,
  refreshTokens,
  nextUserId: () => nextUserId++,
  nextFamilyId: () => 'fam_' + nextFamilyId++,

  // Revoke every token belonging to a family. Called on logout and, crucially,
  // when refresh-token reuse is detected. Returns how many tokens were killed.
  revokeFamily(familyId) {
    let killed = 0;
    for (const [tok, rec] of refreshTokens) {
      if (rec.familyId === familyId) {
        refreshTokens.delete(tok);
        killed++;
      }
    }
    return killed;
  },
};
