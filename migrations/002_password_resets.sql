-- Password reset tokens. Like sessions, we store only the SHA-256 of the token that goes
-- into the emailed link, so a leaked DB dump cannot be turned into working reset links.
-- A token is single-use (used_at), short-lived (expires_at) and dies with its user.
CREATE TABLE password_resets (
  token_hash  TEXT PRIMARY KEY,
  user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at  TIMESTAMPTZ NOT NULL,
  used_at     TIMESTAMPTZ
);
CREATE INDEX password_resets_user_idx ON password_resets(user_id, created_at);
