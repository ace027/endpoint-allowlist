-- The companies whose computers are looked after here. Everything but the people
-- who sign in belongs to exactly one of them, by way of its group.
CREATE TABLE IF NOT EXISTS clients (
  id         text PRIMARY KEY,
  name       text NOT NULL UNIQUE,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS groups (
  id              text PRIMARY KEY,
  -- Never changes, so what was looked up once stays true.
  client_id       text NOT NULL REFERENCES clients(id),
  name            text NOT NULL,
  lab             boolean NOT NULL DEFAULT false,
  mode            text NOT NULL DEFAULT 'learning' CHECK (mode IN ('learning','audit','enforce')),
  current_version bigint NOT NULL DEFAULT 0,
  created_at      timestamptz NOT NULL DEFAULT now(),
  -- The last line of defence for "never block on a real computer".
  CONSTRAINT enforce_only_in_lab CHECK (mode <> 'enforce' OR lab),
  UNIQUE (client_id, name)
);
-- Stops administrators of a computer from switching the agent off.
ALTER TABLE groups ADD COLUMN IF NOT EXISTS protect boolean NOT NULL DEFAULT false
  CONSTRAINT protect_only_in_lab CHECK (NOT protect OR lab);
-- Turns macros off in Office.
ALTER TABLE groups ADD COLUMN IF NOT EXISTS macros_off boolean NOT NULL DEFAULT false
  CONSTRAINT macros_off_only_in_lab CHECK (NOT macros_off OR lab);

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

-- Limits on which other computers a computer may talk to, kept like fences.
CREATE TABLE IF NOT EXISTS network_rules (
  id         text PRIMARY KEY,
  group_id   text NOT NULL REFERENCES groups(id),
  body       jsonb NOT NULL,
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz
);
CREATE INDEX IF NOT EXISTS network_rules_active ON network_rules (group_id) WHERE revoked_at IS NULL;

-- Programs that people may start with administrator rights, kept like fences.
CREATE TABLE IF NOT EXISTS elevation_rules (
  id         text PRIMARY KEY,
  group_id   text NOT NULL REFERENCES groups(id),
  body       jsonb NOT NULL,
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz
);
CREATE INDEX IF NOT EXISTS elevation_rules_active ON elevation_rules (group_id) WHERE revoked_at IS NULL;

-- Which websites people may visit, kept like fences.
CREATE TABLE IF NOT EXISTS web_rules (
  id         text PRIMARY KEY,
  group_id   text NOT NULL REFERENCES groups(id),
  body       jsonb NOT NULL,
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz
);
CREATE INDEX IF NOT EXISTS web_rules_active ON web_rules (group_id) WHERE revoked_at IS NULL;

-- What computers may reach without a VPN, kept like fences.
CREATE TABLE IF NOT EXISTS remote_rules (
  id         text PRIMARY KEY,
  group_id   text NOT NULL REFERENCES groups(id),
  body       jsonb NOT NULL,
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz
);
CREATE INDEX IF NOT EXISTS remote_rules_active ON remote_rules (group_id) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS remote_rules_gateway ON remote_rules ((body->>'gateway')) WHERE revoked_at IS NULL;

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
-- The last thing in last_error that was not empty. The computer says it only once.
ALTER TABLE devices ADD COLUMN IF NOT EXISTS problem text NOT NULL DEFAULT '';
ALTER TABLE devices ADD COLUMN IF NOT EXISTS problem_at timestamptz;
-- When it last said that it waits for callers, and at which relays.
ALTER TABLE devices ADD COLUMN IF NOT EXISTS gateway_seen timestamptz;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS gateway_relays text[] NOT NULL DEFAULT '{}';
CREATE INDEX IF NOT EXISTS devices_group ON devices (group_id, id);

-- Each client has its own, because computers say what is in here, and one client's
-- computer must not be able to mislead another client.
CREATE TABLE IF NOT EXISTS files (
  id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  client_id  text NOT NULL REFERENCES clients(id),
  sha256     text NOT NULL,
  signers    jsonb NOT NULL,
  path       text NOT NULL,
  first_seen timestamptz NOT NULL DEFAULT now(),
  UNIQUE (client_id, sha256)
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
-- The day of the last report by the server's clock, for the clean-up. Only the day, so
-- that a report seldom has to change an index.
ALTER TABLE observations ADD COLUMN IF NOT EXISTS received_on date NOT NULL DEFAULT current_date;
CREATE INDEX IF NOT EXISTS observations_received ON observations (received_on);
CREATE INDEX IF NOT EXISTS observations_file ON observations (file_id);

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

-- The same for network rules.
CREATE TABLE IF NOT EXISTS network_events (
  rule_id    text NOT NULL REFERENCES network_rules(id),
  device_id  text NOT NULL REFERENCES devices(id),
  -- A hash of what makes two events the same.
  key        bytea NOT NULL,
  direction  text NOT NULL,
  outcome    text NOT NULL,
  program    text NOT NULL,
  -- What rules know the program by.
  identity   jsonb NOT NULL,
  -- The other computer.
  address    text NOT NULL,
  -- Of the computer that the connection goes to.
  port       integer NOT NULL,
  count      bigint NOT NULL,
  first_seen timestamptz NOT NULL,
  last_seen  timestamptz NOT NULL,
  PRIMARY KEY (rule_id, device_id, key)
);
CREATE INDEX IF NOT EXISTS network_events_age ON network_events (last_seen);

-- Every start with administrator rights.
CREATE TABLE IF NOT EXISTS elevation_events (
  rule_id    text NOT NULL REFERENCES elevation_rules(id),
  device_id  text NOT NULL REFERENCES devices(id),
  id         text NOT NULL,
  program    text NOT NULL,
  identity   jsonb NOT NULL,
  arguments  text NOT NULL,
  person     text NOT NULL,
  sid        text NOT NULL,
  reason     text NOT NULL,
  last_seen  timestamptz NOT NULL,
  PRIMARY KEY (device_id, id)
);
CREATE INDEX IF NOT EXISTS elevation_events_rule ON elevation_events (rule_id, last_seen);
CREATE INDEX IF NOT EXISTS elevation_events_age ON elevation_events (last_seen);

-- Websites that a web rule refused, or would have refused.
CREATE TABLE IF NOT EXISTS web_events (
  rule_id    text NOT NULL REFERENCES web_rules(id),
  device_id  text NOT NULL REFERENCES devices(id),
  -- A hash of what makes two events the same.
  key        bytea NOT NULL,
  outcome    text NOT NULL,
  host       text NOT NULL,
  -- What it counted as at the time.
  category   text,
  program    text NOT NULL,
  person     text NOT NULL,
  sid        text NOT NULL,
  count      bigint NOT NULL,
  first_seen timestamptz NOT NULL,
  last_seen  timestamptz NOT NULL,
  PRIMARY KEY (rule_id, device_id, key)
);
CREATE INDEX IF NOT EXISTS web_events_age ON web_events (last_seen);

-- Every connection that a computer asked for under a remote access rule. The server
-- writes the row itself when it is asked. The gateway only adds how it went.
CREATE TABLE IF NOT EXISTS remote_events (
  -- Made up by the computer that asks.
  device_id  text NOT NULL REFERENCES devices(id),
  id         text NOT NULL,
  -- The rule that shows it. This follows when a rule is changed.
  rule_id    text NOT NULL REFERENCES remote_rules(id),
  -- The rule that gave out the ticket. This never changes: the connection ends when
  -- that rule does.
  made_from  text NOT NULL REFERENCES remote_rules(id),
  gateway_id text NOT NULL REFERENCES devices(id),
  host       text NOT NULL,
  port       integer NOT NULL,
  person     text NOT NULL,
  sid        text NOT NULL,
  program    text NOT NULL,
  -- Why it got no ticket. Empty if it got one.
  refused    text NOT NULL DEFAULT '',
  asked_at   timestamptz NOT NULL DEFAULT now(),
  opened_at  timestamptz,
  ended_at   timestamptz,
  -- In bytes.
  sent       bigint NOT NULL DEFAULT 0,
  received   bigint NOT NULL DEFAULT 0,
  last_seen  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (gateway_id, id)
);
CREATE INDEX IF NOT EXISTS remote_events_rule ON remote_events (rule_id, asked_at);
CREATE INDEX IF NOT EXISTS remote_events_open ON remote_events (device_id) WHERE ended_at IS NULL AND refused = '';
CREATE INDEX IF NOT EXISTS remote_events_refused ON remote_events (device_id, asked_at) WHERE refused <> '';
CREATE INDEX IF NOT EXISTS remote_events_age ON remote_events (last_seen);

-- Which sites each computer visited, without saying who did.
CREATE TABLE IF NOT EXISTS web_visits (
  group_id   text NOT NULL REFERENCES groups(id),
  device_id  text NOT NULL REFERENCES devices(id),
  site       text NOT NULL,
  internal   boolean NOT NULL,
  count      bigint NOT NULL,
  first_seen timestamptz NOT NULL,
  last_seen  timestamptz NOT NULL,
  PRIMARY KEY (group_id, device_id, site)
);
CREATE INDEX IF NOT EXISTS web_visits_age ON web_visits (last_seen);

-- What kind of site each one is. All clients share this list, so nothing in it may
-- say who visited a site, and nobody gets to see that a site is on it already.
CREATE TABLE IF NOT EXISTS sites (
  name       text PRIMARY KEY,
  -- NULL while it is not sorted, or if nobody could tell.
  category   text,
  sorted_at  timestamptz,
  next_try   timestamptz NOT NULL DEFAULT now(),
  tries      integer NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS sites_due ON sites (next_try);

-- Which clients want to know about which sites.
CREATE TABLE IF NOT EXISTS client_sites (
  client_id  text NOT NULL REFERENCES clients(id),
  site       text NOT NULL,
  -- The computer that asked first.
  device_id  text NOT NULL REFERENCES devices(id),
  added_at   timestamptz NOT NULL DEFAULT now(),
  last_seen  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (client_id, site)
);
CREATE INDEX IF NOT EXISTS client_sites_site ON client_sites (site);
CREATE INDEX IF NOT EXISTS client_sites_device ON client_sites (device_id, added_at);
CREATE INDEX IF NOT EXISTS client_sites_new ON client_sites (client_id, added_at);
CREATE INDEX IF NOT EXISTS client_sites_age ON client_sites (last_seen);

-- How many sites were sent out for sorting on each day, to keep to a limit.
CREATE TABLE IF NOT EXISTS sorting_days (
  day        date PRIMARY KEY,
  sites      bigint NOT NULL
);

-- The downloaded lists of dangerous sites, as they were the last time that worked.
CREATE TABLE IF NOT EXISTS danger_sources (
  url        text PRIMARY KEY,
  -- The marks of the names, 8 bytes each. See `web::mark`.
  marks      bytea NOT NULL DEFAULT '',
  -- What the list's server calls this version.
  version    text NOT NULL DEFAULT '',
  -- When it was last known to be up to date.
  fetched_at timestamptz,
  next_try   timestamptz NOT NULL DEFAULT now(),
  error      text NOT NULL DEFAULT ''
);
-- All of them together, and in which generation each name got on or off the list.
-- So a computer only needs to get what has changed.
CREATE TABLE IF NOT EXISTS dangers (
  mark       bigint PRIMARY KEY,
  listed     boolean NOT NULL,
  generation bigint NOT NULL,
  changed_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS dangers_changes ON dangers (generation, mark);
CREATE INDEX IF NOT EXISTS dangers_gone ON dangers (changed_at) WHERE NOT listed;
-- Names that somebody took off the lists, for all clients.
CREATE TABLE IF NOT EXISTS danger_exceptions (
  name       text PRIMARY KEY,
  reason     text NOT NULL,
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS dangers_state (
  one        boolean PRIMARY KEY DEFAULT true CHECK (one),
  generation bigint NOT NULL DEFAULT 0,
  -- Computers that have seen less than this may have missed something that is not kept
  -- any more.
  oldest     bigint NOT NULL DEFAULT 0
);
INSERT INTO dangers_state DEFAULT VALUES ON CONFLICT DO NOTHING;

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
-- For a request for administrator rights: the arguments, and the SID of who asks.
ALTER TABLE access_requests ADD COLUMN IF NOT EXISTS elevate jsonb;
CREATE INDEX IF NOT EXISTS access_requests_pending ON access_requests (created_at) WHERE status = 'pending';

CREATE TABLE IF NOT EXISTS admins (
  name       text PRIMARY KEY,
  token_hash bytea NOT NULL UNIQUE,
  -- What they may do for every client, now and later. Null if they are only
  -- there for some clients.
  role       text CHECK (role IN ('viewer','approver','admin')),
  disabled   boolean NOT NULL DEFAULT false
);

-- What people may do for one client. The higher of the two roles counts.
CREATE TABLE IF NOT EXISTS client_roles (
  admin     text NOT NULL REFERENCES admins(name),
  client_id text NOT NULL REFERENCES clients(id),
  role      text NOT NULL CHECK (role IN ('viewer','approver','admin')),
  PRIMARY KEY (admin, client_id)
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash bytea PRIMARY KEY,
  admin      text NOT NULL REFERENCES admins(name),
  expires_at timestamptz NOT NULL
);

-- Each entry's hash covers the one before it, so an edited, removed or
-- reordered entry breaks the chain. Each client has a chain of its own. The one
-- with an empty client is about the service itself: clients, people, signing in.
CREATE TABLE IF NOT EXISTS audit_log (
  client_id text NOT NULL,
  seq       bigint NOT NULL,
  at        text NOT NULL,
  actor     text NOT NULL,
  action    text NOT NULL,
  target    text NOT NULL,
  detail    text NOT NULL,
  prev_hash text NOT NULL,
  hash      text NOT NULL,
  PRIMARY KEY (client_id, seq)
);

-- Databases from before there were clients get one for all they hold.
DO $$ BEGIN
  IF EXISTS (SELECT FROM information_schema.columns
             WHERE table_schema = current_schema() AND table_name = 'groups' AND column_name = 'client_id') THEN
    RETURN;
  END IF;
  INSERT INTO clients (id, name) SELECT 'client_first', 'First client' WHERE EXISTS (SELECT FROM groups);
  ALTER TABLE groups ADD COLUMN client_id text REFERENCES clients(id);
  UPDATE groups SET client_id = 'client_first';
  ALTER TABLE groups ALTER COLUMN client_id SET NOT NULL, DROP CONSTRAINT groups_name_key, ADD UNIQUE (client_id, name);
  ALTER TABLE files ADD COLUMN client_id text REFERENCES clients(id);
  UPDATE files SET client_id = 'client_first';
  ALTER TABLE files ALTER COLUMN client_id SET NOT NULL, DROP CONSTRAINT files_sha256_key, ADD UNIQUE (client_id, sha256);
  ALTER TABLE admins ALTER COLUMN role DROP NOT NULL;
  ALTER TABLE audit_log ADD COLUMN client_id text NOT NULL DEFAULT '';
  ALTER TABLE audit_log ALTER COLUMN client_id DROP DEFAULT, DROP CONSTRAINT audit_log_pkey, ADD PRIMARY KEY (client_id, seq);
END $$;
