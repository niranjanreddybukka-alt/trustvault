-- TrustVault initial schema.
-- gen_random_uuid() is built into Postgres 13+.

CREATE TABLE users (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email         TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role          TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Sessions live on the server. The cookie only holds a random token;
-- we store its SHA-256 so a leaked DB dump cannot be replayed as cookies.
CREATE TABLE sessions (
  token_hash  TEXT PRIMARY KEY,
  user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf_token  TEXT NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at  TIMESTAMPTZ NOT NULL
);
CREATE INDEX sessions_user_idx ON sessions(user_id);

CREATE TABLE documents (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  filename    TEXT NOT NULL,
  mime_type   TEXT NOT NULL,
  size_bytes  INTEGER NOT NULL,
  sha256      TEXT NOT NULL,
  content     BYTEA NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX documents_owner_idx ON documents(owner_id);

-- One row = one live grant. Revoking deletes the row, so there is nothing
-- left that any later request could match. History lives in audit_log.
CREATE TABLE shares (
  document_id UUID NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
  grantee_id  UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  permission  TEXT NOT NULL CHECK (permission IN ('view', 'download')),
  granted_by  UUID NOT NULL REFERENCES users(id),
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (document_id, grantee_id)
);
CREATE INDEX shares_grantee_idx ON shares(grantee_id);

-- Append-only, hash-chained audit trail.
-- No foreign keys on purpose: entries must outlive deleted documents/users.
CREATE TABLE audit_log (
  seq            BIGINT PRIMARY KEY,
  occurred_at    TIMESTAMPTZ NOT NULL,
  actor_id       UUID,
  actor_email    TEXT,
  action         TEXT NOT NULL,
  outcome        TEXT NOT NULL CHECK (outcome IN ('success', 'denied', 'failure')),
  document_id    UUID,
  document_name  TEXT,
  doc_owner_id   UUID,
  detail         TEXT,
  prev_hash      TEXT NOT NULL,
  hash           TEXT NOT NULL UNIQUE
);
CREATE INDEX audit_doc_owner_idx ON audit_log(doc_owner_id);
CREATE INDEX audit_document_idx ON audit_log(document_id);

-- The database itself refuses to change history, whatever the app code does.
CREATE FUNCTION audit_log_immutable() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'audit_log is append-only: % is not allowed', TG_OP;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_log_no_update
  BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();

CREATE TRIGGER audit_log_no_truncate
  BEFORE TRUNCATE ON audit_log
  FOR EACH STATEMENT EXECUTE FUNCTION audit_log_immutable();
