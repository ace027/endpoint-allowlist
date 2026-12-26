-- The database as it was before there were clients, with a group and an audit entry in it.
CREATE TABLE IF NOT EXISTS groups (
  id              text PRIMARY KEY,
  name            text NOT NULL UNIQUE,
  lab             boolean NOT NULL DEFAULT false,
  mode            text NOT NULL DEFAULT 'learning' CHECK (mode IN ('learning','audit','enforce')),
  current_version bigint NOT NULL DEFAULT 0,
  created_at      timestamptz NOT NULL DEFAULT now(),
  -- The last line of defence for "never block on a real computer".
  CONSTRAINT enforce_only_in_lab CHECK (mode <> 'enforce' OR lab)
);
-- Stops administrators of a computer from switching the agent off.
ALTER TABLE groups ADD COLUMN IF NOT EXISTS protect boolean NOT NULL DEFAULT false
  CONSTRAINT protect_only_in_lab CHECK (NOT protect OR lab);

CREATE TABLE IF NOT EXISTS rules (
  id         text PRIMARY KEY,
  group_id   text NOT NULL REFERENCES groups(id),
  body       jsonb NOT NULL,
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz
);
CREATE INDEX IF NOT EXISTS rules_active ON rules (group_id) WHERE revoked_at IS NULL;

-- Limits on what approved programs may do. A changed fence is a new row, so that
-- an older policy version can bring the old one back.
CREATE TABLE IF NOT EXISTS fences (
  id         text PRIMARY KEY,
  group_id   text NOT NULL REFERENCES groups(id),
  body       jsonb NOT NULL,
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz
);
CREATE INDEX IF NOT EXISTS fences_active ON fences (group_id) WHERE revoked_at IS NULL;

-- Limits on USB drives and network shares, kept like fences.
CREATE TABLE IF NOT EXISTS storage_rules (
  id         text PRIMARY KEY,
  group_id   text NOT NULL REFERENCES groups(id),
  body       jsonb NOT NULL,
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz
);
CREATE INDEX IF NOT EXISTS storage_rules_active ON storage_rules (group_id) WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS policies (
  group_id   text NOT NULL REFERENCES groups(id),
  version    bigint NOT NULL,
  envelope   jsonb NOT NULL,
  reason     text NOT NULL,
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (group_id, version)
);

CREATE TABLE IF NOT EXISTS enrollment_tokens (
  id         text PRIMARY KEY,
  token_hash bytea NOT NULL UNIQUE,
  group_id   text NOT NULL REFERENCES groups(id),
  uses_left  int NOT NULL CHECK (uses_left >= 0),
  expires_at timestamptz NOT NULL,
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS devices (
  id              text PRIMARY KEY,
  group_id        text NOT NULL REFERENCES groups(id),
  hostname        text NOT NULL,
  platform        text NOT NULL,
  -- A throwaway test computer. Always matches its group.
  lab             boolean NOT NULL,
  agent_version   text NOT NULL,
  public_key      bytea NOT NULL UNIQUE,
  seq             bigint NOT NULL DEFAULT 0,
  batch_seq       bigint NOT NULL DEFAULT 0,
  applied_version bigint NOT NULL DEFAULT 0,
  applied_mode    text NOT NULL DEFAULT '',
  driver          text NOT NULL DEFAULT '',
  last_error      text NOT NULL DEFAULT '',
  -- Set when a validly signed request reuses an old counter, which is what a
  -- copied disk image looks like.
  duplicate_at    timestamptz,
  enrolled_at     timestamptz NOT NULL DEFAULT now(),
  last_seen       timestamptz,
  revoked_at      timestamptz
) WITH (fillfactor = 70);
ALTER TABLE devices ADD COLUMN IF NOT EXISTS protection text NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS devices_group ON devices (group_id, id);

CREATE TABLE IF NOT EXISTS files (
  id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  sha256     text NOT NULL UNIQUE,
  signers    jsonb NOT NULL,
  path       text NOT NULL,
  first_seen timestamptz NOT NULL DEFAULT now()
);
-- What its maker recorded in it. Deny rules can go by this.
ALTER TABLE files ADD COLUMN IF NOT EXISTS name text NOT NULL DEFAULT '';

-- One row per computer, file and outcome, with a count. It grows with the number
-- of different files, not with how often they run.
CREATE TABLE IF NOT EXISTS observations (
  group_id   text NOT NULL,
  file_id    bigint NOT NULL REFERENCES files(id),
  device_id  text NOT NULL REFERENCES devices(id),
  outcome    text NOT NULL,
  path       text NOT NULL,
  count      bigint NOT NULL,
  first_seen timestamptz NOT NULL,
  last_seen  timestamptz NOT NULL,
  PRIMARY KEY (group_id, file_id, device_id, outcome)
);

-- What fences refused or would have refused. Rows go after 30 days without a
-- repeat, because programs keep touching new files.
CREATE TABLE IF NOT EXISTS fence_events (
  fence_id   text NOT NULL REFERENCES fences(id),
  device_id  text NOT NULL REFERENCES devices(id),
  -- A hash of the next four, which can be too long for an index.
  key        bytea NOT NULL,
  deed       text NOT NULL,
  outcome    text NOT NULL,
  program    text NOT NULL,
  target     text NOT NULL,
  -- For a program that was started, what fences go by.
  started    jsonb,
  count      bigint NOT NULL,
  first_seen timestamptz NOT NULL,
  last_seen  timestamptz NOT NULL,
  PRIMARY KEY (fence_id, device_id, key)
);
CREATE INDEX IF NOT EXISTS fence_events_age ON fence_events (last_seen);

-- The same for storage rules.
CREATE TABLE IF NOT EXISTS storage_events (
  rule_id    text NOT NULL REFERENCES storage_rules(id),
  device_id  text NOT NULL REFERENCES devices(id),
  -- A hash of what makes two events the same.
  key        bytea NOT NULL,
  access     text NOT NULL,
  outcome    text NOT NULL,
  program    text NOT NULL,
  -- What rules know the program by.
  identity   jsonb NOT NULL,
  person     text NOT NULL,
  sid        text NOT NULL,
  target     text NOT NULL,
  drive      jsonb,
  count      bigint NOT NULL,
  first_seen timestamptz NOT NULL,
  last_seen  timestamptz NOT NULL,
  PRIMARY KEY (rule_id, device_id, key)
);
CREATE INDEX IF NOT EXISTS storage_events_age ON storage_events (last_seen);

CREATE TABLE IF NOT EXISTS access_requests (
  device_id  text NOT NULL REFERENCES devices(id),
  id         text NOT NULL,
  group_id   text NOT NULL,
  file       jsonb NOT NULL,
  path       text NOT NULL,
  username   text NOT NULL,
  reason     text NOT NULL,
  status     text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','denied')),
  note       text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now(),
  decided_at timestamptz,
  decided_by text,
  rule_id    text,
  PRIMARY KEY (device_id, id)
);
CREATE INDEX IF NOT EXISTS access_requests_pending ON access_requests (created_at) WHERE status = 'pending';

CREATE TABLE IF NOT EXISTS admins (
  name       text PRIMARY KEY,
  token_hash bytea NOT NULL UNIQUE,
  role       text NOT NULL CHECK (role IN ('viewer','approver','admin')),
  disabled   boolean NOT NULL DEFAULT false
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash bytea PRIMARY KEY,
  admin      text NOT NULL REFERENCES admins(name),
  expires_at timestamptz NOT NULL
);

-- Each entry's hash covers the one before it, so an edited, removed or
-- reordered entry breaks the chain.
CREATE TABLE IF NOT EXISTS audit_log (
  seq       bigint PRIMARY KEY,
  at        text NOT NULL,
  actor     text NOT NULL,
  action    text NOT NULL,
  target    text NOT NULL,
  detail    text NOT NULL,
  prev_hash text NOT NULL,
  hash      text NOT NULL
);

INSERT INTO groups (id, name) VALUES ('grp_old', 'Office');
INSERT INTO files (sha256, signers, path) VALUES (repeat('a', 64), '[]', 'a.exe');
INSERT INTO audit_log VALUES (1, '2026-12-01T10:00:00.000000Z', 'ann', 'group.create', 'grp_old',
  '{"lab":false,"name":"Office"}', '', '51116267375f57c2f0f34cdbdab94dd270c0b16415c200b58391b73c098d9ca7');
