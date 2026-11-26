BEGIN;

-- gen_random_uuid() needs pgcrypto on some PG builds; harmless if already core.
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Index naming convention:
--   idx_<table>_<columns>        normal / partial indexes
--   uq_<table>_<purpose>         unique indexes (other than PK / UNIQUE constraints)


-- =============================================================================
-- portal_users — dashboard (portal) login accounts. Not the fraud engine's
-- end-user subjects (those are the subscriber_*_risk_profile tables).
-- =============================================================================
-- role is NULL until a SUPERADMIN approves the registration and assigns one.
-- status: PENDING (awaiting approval) | APPROVED | REJECTED
-- is_active is separate: it deactivates an already-approved account.
-- username is stored lowercase; mobile is E.164 ('+' then 7-15 digits).
-- Name/username/email/mobile format, role, status and e-mail kind/status values
-- are enforced in app code (portal_auth_api.py, user_admin_service.py,
-- core/constants.py, seed_superadmin.py), not by CHECK. Only cross-column
-- invariants are enforced here.
--
-- Account e-mail delivery tracking (latest e-mail about this user only):
--   rejection_reason — text of the rejection, kept so a retry can rebuild the mail
--   email_kind       — REGISTRATION_ALERT | APPROVED | REJECTED (NULL = no e-mail owed)
--   email_status     — PENDING | SENT | FAILED | SKIPPED
--   email_attempts   — send attempts for the current e-mail (reset on a new e-mail)
--   email_error      — short, truncated error text of the last failed attempt
--   email_queued_at  — when the e-mail was queued / last claimed for sending
--   email_sent_at    — when it was delivered
-- =============================================================================
CREATE TABLE IF NOT EXISTS portal_users (
    id          UUID         NOT NULL DEFAULT gen_random_uuid(),
    name        VARCHAR(100) NOT NULL,
    mobile      VARCHAR(16)  NOT NULL,
    email       VARCHAR(254) NOT NULL,
    username    VARCHAR(50)  NOT NULL,
    password_hash VARCHAR(60) NOT NULL,
    role        VARCHAR(20),
    status      VARCHAR(20)  NOT NULL DEFAULT 'PENDING',
    is_active   BOOLEAN      NOT NULL DEFAULT FALSE,
    reviewed_by UUID,
    reviewed_at TIMESTAMPTZ,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),

    rejection_reason VARCHAR(150),
    email_kind       VARCHAR(20),
    email_status     VARCHAR(10),
    email_attempts   INTEGER      NOT NULL DEFAULT 0,
    email_error      VARCHAR(150),
    email_queued_at  TIMESTAMPTZ,
    email_sent_at    TIMESTAMPTZ,

    CONSTRAINT portal_users_pkey PRIMARY KEY (id),
    CONSTRAINT portal_users_mobile_key UNIQUE (mobile),
    CONSTRAINT portal_users_username_key UNIQUE (username),
    CONSTRAINT portal_users_email_key UNIQUE (email),
    CONSTRAINT portal_users_reviewed_by_fkey
        FOREIGN KEY (reviewed_by) REFERENCES portal_users(id),
    CONSTRAINT portal_users_role_iff_approved
        CHECK ((status = 'APPROVED') = (role IS NOT NULL)),
    CONSTRAINT portal_users_rejection_reason_check
        CHECK (rejection_reason IS NULL OR status = 'REJECTED'),
    CONSTRAINT portal_users_reviewed_pair
        CHECK ((reviewed_by IS NULL) = (reviewed_at IS NULL)),
    CONSTRAINT portal_users_email_kind_status_pair
        CHECK ((email_kind IS NULL) = (email_status IS NULL))
);

CREATE INDEX IF NOT EXISTS idx_portal_users_status ON portal_users (status);

-- at most one superadmin, enforced by the DB itself
CREATE UNIQUE INDEX IF NOT EXISTS uq_portal_users_single_superadmin
    ON portal_users (role) WHERE role = 'SUPERADMIN';

-- keeps the e-mail retry sweep cheap: only rows that still owe an e-mail
CREATE INDEX IF NOT EXISTS idx_portal_users_email_due
    ON portal_users (email_queued_at)
    WHERE email_status IN ('PENDING', 'FAILED');

-- updated_at changes on business edits only (not e-mail bookkeeping columns)
CREATE OR REPLACE FUNCTION set_portal_users_updated_at() RETURNS trigger AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_portal_users_updated_at ON portal_users;
CREATE TRIGGER trg_portal_users_updated_at
    BEFORE UPDATE OF name, mobile, email, username, password_hash, role, status,
                     is_active, reviewed_by, reviewed_at, rejection_reason
    ON portal_users
    FOR EACH ROW EXECUTE FUNCTION set_portal_users_updated_at();


-- =============================================================================
-- password_reset_tokens — short-lived password reset tokens
-- =============================================================================
-- token_hash (SHA-256 of the emailed token) is the primary key; no surrogate id.
-- =============================================================================
CREATE TABLE IF NOT EXISTS password_reset_tokens (
    token_hash  VARCHAR(64) NOT NULL,
    user_id     UUID        NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at  TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,

    CONSTRAINT password_reset_tokens_pkey PRIMARY KEY (token_hash),
    CONSTRAINT password_reset_tokens_user_id_fkey
        FOREIGN KEY (user_id) REFERENCES portal_users(id) ON DELETE CASCADE,
    CONSTRAINT password_reset_expiry_check CHECK (expires_at > created_at)
);

-- count_recent_tokens (user + time window); also serves the FK / cascade lookups
CREATE INDEX IF NOT EXISTS idx_password_reset_tokens_user_created
    ON password_reset_tokens (user_id, created_at DESC);

-- purge job
CREATE INDEX IF NOT EXISTS idx_password_reset_tokens_expires_at
    ON password_reset_tokens (expires_at);

-- at most ONE unused token per user; also serves invalidate_active_tokens
CREATE UNIQUE INDEX IF NOT EXISTS uq_password_reset_tokens_one_active_per_user
    ON password_reset_tokens (user_id) WHERE consumed_at IS NULL;

COMMENT ON TABLE  password_reset_tokens IS 'Single-use password reset tokens. Only the SHA-256 hash is stored, never the raw token.';
COMMENT ON COLUMN password_reset_tokens.token_hash  IS 'SHA-256 hex digest of the emailed token.';
COMMENT ON COLUMN password_reset_tokens.expires_at  IS 'Set by the app from RESET_TOKEN_MINUTES.';
COMMENT ON COLUMN password_reset_tokens.consumed_at IS 'Set when used, or when superseded by a newer token.';


-- =============================================================================
-- subscriber_events — raw incoming event log (append-only)
-- =============================================================================
-- One row per accepted /v2/score event, written by storage/event_repo.py.
-- event_id is the primary key (and the ON CONFLICT target); no surrogate id.
-- The ID columns are UUIDs, normalized to lowercase in core/context.py.
-- Vocabulary values (service, service_sub_method, environment) and the JSON
-- payload shapes are validated in core/context.py, not by CHECK. The one
-- exception is subscriber_type, which is also enforced by a CHECK constraint.
--   service            — lower-case: auth | login | wallet
--   service_sub_method — auth only: pin | wallet | face
--   subscriber_type    — the caller's actor_type, upper-cased
--                        (Context.subscriber_type). One of:
--                        CITIZEN | RESIDENT | VISITOR | AGENT | SYSTEM | ADMIN
--   success            — outcome reported by the upstream service
--
-- Indexes are kept deliberately few: this is the highest-volume insert table.
-- No index on session_id or (subscriber_id, created_at): nothing queries by them
-- (dashboard KPIs are full-table aggregates; per-subscriber lookups hit
-- event_decisions instead). Add one only if a real query needs it.
-- =============================================================================
CREATE TABLE IF NOT EXISTS subscriber_events (
    event_id                   UUID          NOT NULL,
    service                    VARCHAR(10)   NOT NULL,
    service_sub_method         VARCHAR(10),
    correlation_id             UUID          NOT NULL,
    transaction_id             UUID          NOT NULL,
    session_id                 UUID          NOT NULL,
    request_id                 UUID,
    subscriber_id              UUID          NOT NULL,
    subscriber_type            VARCHAR(20)   NOT NULL,
    exception_code             VARCHAR(64),
    event_time                 TIMESTAMPTZ   NOT NULL,
    environment                VARCHAR(10)   NOT NULL,
    security_payload           JSONB         NOT NULL,
    biometric_payload          JSONB,
    document_payload           JSONB,
    wallet_payload             JSONB,
    biometric_method           BOOLEAN       NOT NULL DEFAULT FALSE,
    success                    BOOLEAN       NOT NULL,
    status                     VARCHAR(11)   NOT NULL,
    event_failure_reason       VARCHAR(30),
    profile_update_status      VARCHAR(11)   NOT NULL,
    baseline_update_status     VARCHAR(11)   NOT NULL,
    created_at                 TIMESTAMPTZ   NOT NULL DEFAULT NOW(),

    CONSTRAINT subscriber_events_pkey PRIMARY KEY (event_id),
    CONSTRAINT subscriber_events_event_subscriber_key UNIQUE (event_id, subscriber_id),  -- composite FK target
    CONSTRAINT subscriber_events_failed_has_reason
        CHECK ((status = 'FAILED') = (event_failure_reason IS NOT NULL)),
    CONSTRAINT subscriber_events_subscriber_type_check
        CHECK (subscriber_type IN ('CITIZEN','RESIDENT','VISITOR','AGENT','SYSTEM','ADMIN'))
) WITH (
    fillfactor = 70,
    autovacuum_vacuum_scale_factor = 0.02,
    autovacuum_analyze_scale_factor = 0.05
);

CREATE INDEX IF NOT EXISTS idx_subscriber_events_created_at
    ON subscriber_events (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_subscriber_events_exception_code
    ON subscriber_events (exception_code) WHERE exception_code IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_subscriber_events_failed
    ON subscriber_events (created_at DESC)
    WHERE event_failure_reason IS NOT NULL;

-- Append-only, except these columns:
--   status / event_failure_reason                   : IN_PROGRESS -> SCORED or FAILED, then final.
--   profile_update_status / baseline_update_status  : IN_PROGRESS -> UPDATED or FAILED, then final.
-- Status rules: IN_PROGRESS -> final once, never changed back.
CREATE OR REPLACE FUNCTION fn_subscriber_events_guard() RETURNS trigger AS $$
BEGIN
    IF OLD.status <> 'IN_PROGRESS'
       AND (NEW.status <> OLD.status
            OR NEW.event_failure_reason IS DISTINCT FROM OLD.event_failure_reason) THEN
        RAISE EXCEPTION 'a % event cannot change status', OLD.status;
    END IF;

    IF OLD.profile_update_status <> 'IN_PROGRESS' AND NEW.profile_update_status <> OLD.profile_update_status THEN
        RAISE EXCEPTION 'profile_update_status is final once set';
    END IF;
    IF OLD.baseline_update_status <> 'IN_PROGRESS' AND NEW.baseline_update_status <> OLD.baseline_update_status THEN
        RAISE EXCEPTION 'baseline_update_status is final once set';
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION fn_forbid_modify() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION '% is append-only', TG_TABLE_NAME;
END;
$$ LANGUAGE plpgsql;


-- 1) The original event columns can never be updated.
DROP TRIGGER IF EXISTS trg_subscriber_events_immutable ON subscriber_events;
CREATE TRIGGER trg_subscriber_events_immutable
    BEFORE UPDATE OF event_id, service, service_sub_method,
                     correlation_id, transaction_id, session_id, request_id,
                     subscriber_id, subscriber_type, exception_code, event_time,
                     environment, security_payload, biometric_payload,
                     document_payload, wallet_payload, biometric_method,
                     success, created_at
    ON subscriber_events
    FOR EACH ROW EXECUTE FUNCTION fn_forbid_modify();

-- 2) The four status columns follow the rules above.
DROP TRIGGER IF EXISTS trg_subscriber_events_append_only ON subscriber_events;
CREATE TRIGGER trg_subscriber_events_append_only
    BEFORE UPDATE OF status, event_failure_reason, profile_update_status, baseline_update_status
    ON subscriber_events
    FOR EACH ROW EXECUTE FUNCTION fn_subscriber_events_guard();

-- 3) No deletes.
DROP TRIGGER IF EXISTS trg_subscriber_events_no_delete ON subscriber_events;
CREATE TRIGGER trg_subscriber_events_no_delete
    BEFORE DELETE ON subscriber_events
    FOR EACH ROW EXECUTE FUNCTION fn_forbid_modify();

DROP TRIGGER IF EXISTS trg_subscriber_events_no_truncate ON subscriber_events;
CREATE TRIGGER trg_subscriber_events_no_truncate
    BEFORE TRUNCATE ON subscriber_events
    FOR EACH STATEMENT EXECUTE FUNCTION fn_forbid_modify();

COMMENT ON TABLE  subscriber_events IS 'Append-only log of every accepted scoring event, exactly as received.';
COMMENT ON COLUMN subscriber_events.success IS 'Outcome reported by the upstream service for this event.';
COMMENT ON COLUMN subscriber_events.event_time IS 'Event time from the caller (UTC); created_at is when we stored it.';


-- =============================================================================
-- event_decisions — scored outcome per event (append-only, immutable record)
-- =============================================================================
-- Written by storage/decision_repo.py in the same transaction as the event.
-- event_id is the primary key (one decision per event) and the FK to subscriber_events.
-- exception_code is NOT stored here: it lives on subscriber_events under the same
-- event_id and is read through a join.
--   service           — lower-case auth | login | wallet (same as subscriber_events.service)
--   exception_score   — flat points added for the event's exception_code,
--                       applied BEFORE the 0-100 cap.
--   session_amplifier — multiplier applied AFTER the cap, based on the
--                       session's accumulated risk state.
--   pre_profile_score — score after the session amplifier, before the profile one.
--   profile_amplifier — multiplier from the subscriber's identity profile (>= 1.0).
--   score             — final: min(100, pre_profile_score * profile_amplifier)
-- risk_level is CHECKed because classify_risk() can return 'UNKNOWN', which
-- must never be stored. Other values come from validated input / capped math.
--
-- Indexes match the dashboard's filter + sort pattern (filter on one column,
-- ORDER BY created_at DESC LIMIT n), so each filter column is paired with
-- created_at instead of being indexed alone (low-cardinality columns alone
-- are rarely used by the planner).
-- =============================================================================
CREATE TABLE IF NOT EXISTS event_decisions (
    event_id                    UUID          NOT NULL,
    service                     VARCHAR(10)   NOT NULL,
    subscriber_id               UUID          NOT NULL,
    score                       INTEGER       NOT NULL,
    risk_level                  VARCHAR(10)   NOT NULL,
    triggered_rules             TEXT[]        NOT NULL,
    rule_weights                JSONB         NOT NULL DEFAULT '{}',
    features                    JSONB         NOT NULL,
    active_liveness_suggestion  JSONB,
    exception_score             NUMERIC(5,2),
    session_amplifier           NUMERIC(4,3),
    pre_profile_score           INTEGER,
    profile_amplifier           NUMERIC(4,3),
    config_version              TEXT          NOT NULL,
    created_at                  TIMESTAMPTZ   NOT NULL DEFAULT NOW(),

    CONSTRAINT event_decisions_pkey PRIMARY KEY (event_id),
    CONSTRAINT event_decisions_event_id_fkey
        FOREIGN KEY (event_id) REFERENCES subscriber_events (event_id),
    CONSTRAINT event_decisions_risk_level_check
        CHECK (risk_level IN ('NORISK', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'))
);

CREATE INDEX IF NOT EXISTS idx_event_decisions_created_at
    ON event_decisions (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_event_decisions_service_created
    ON event_decisions (service, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_event_decisions_risk_level_created
    ON event_decisions (risk_level, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_event_decisions_subscriber_created
    ON event_decisions (subscriber_id, created_at DESC);

-- partial: only flagged-IP rows are indexed, so write cost is near zero.
-- fetch_ip_threat_stats must use the exact same expression to match this.
CREATE INDEX IF NOT EXISTS idx_event_decisions_flagged_ip
    ON event_decisions (created_at)
    WHERE features->>'ip_is_flagged' = '1';

DROP TRIGGER IF EXISTS trg_event_decisions_append_only ON event_decisions;
CREATE TRIGGER trg_event_decisions_append_only
    BEFORE UPDATE OR DELETE ON event_decisions
    FOR EACH ROW EXECUTE FUNCTION fn_forbid_modify();

DROP TRIGGER IF EXISTS trg_event_decisions_no_truncate ON event_decisions;
CREATE TRIGGER trg_event_decisions_no_truncate
    BEFORE TRUNCATE ON event_decisions
    FOR EACH STATEMENT EXECUTE FUNCTION fn_forbid_modify();


-- =============================================================================
-- fraud_action_outcomes — action actually applied by the originating service
-- =============================================================================
-- Written by storage/action_storing_repo.py via POST /v2/actions.
-- Insert-only: the first action recorded for an event is final. A different
-- action for the same event is rejected with 409 by the API.
-- event_id is the primary key (one outcome per event).
-- subscriber_id / service are copied from the stored event; the composite
-- FK guarantees subscriber_id always belongs to that event.
-- =============================================================================
CREATE TABLE IF NOT EXISTS fraud_action_outcomes (
    event_id        UUID         NOT NULL,
    subscriber_id   UUID         NOT NULL,
    service         VARCHAR(10)  NOT NULL,
    action          VARCHAR(32)  NOT NULL,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),

    CONSTRAINT fraud_action_outcomes_pkey PRIMARY KEY (event_id),
    CONSTRAINT fraud_action_outcomes_event_subscriber_fkey
        FOREIGN KEY (event_id, subscriber_id)
        REFERENCES subscriber_events (event_id, subscriber_id)
);

CREATE INDEX IF NOT EXISTS idx_fraud_action_outcomes_subscriber_created
    ON fraud_action_outcomes (subscriber_id, created_at DESC);


-- =============================================================================
-- subscriber_service_risk_profile — per-subscriber, per-service rolling risk score
-- =============================================================================
-- One row per (subscriber_id, service), upserted by storage/profile_repo.py
-- after each scored event. effective_score is not stored: it is
-- last_blended_score + escalation_score, computed on read.
-- service is lower-case, same as subscriber_events.service. Scores are clamped to
-- 0-100 in profile_repo.py.
--
-- Updated on every event, so fillfactor is lowered to leave room for HOT
-- updates. Deliberately NO secondary index here: the score columns change on
-- every update, and indexing them would disable HOT. If the per-service roster
-- ever gets slow, add an expression index knowing that trade-off.
-- =============================================================================
CREATE TABLE IF NOT EXISTS subscriber_service_risk_profile (
    subscriber_id         UUID          NOT NULL,
    service               VARCHAR(10)   NOT NULL,
    rolling_score         NUMERIC(5,2)  NOT NULL DEFAULT 0,
    last_blended_score    NUMERIC(5,2),                  -- burst+rolling blend at last write
    event_count           INTEGER       NOT NULL DEFAULT 0,
    last_event_id         UUID,
    last_event_time       TIMESTAMPTZ,
    last_risk_level       VARCHAR(10),
    escalation_score      NUMERIC(5,2)  NOT NULL DEFAULT 0,
    escalation_updated_at TIMESTAMPTZ,
    updated_at            TIMESTAMPTZ   NOT NULL DEFAULT NOW(),

    CONSTRAINT subscriber_service_risk_profile_pkey
        PRIMARY KEY (subscriber_id, service),
    CONSTRAINT subscriber_service_risk_profile_last_event_fkey
        FOREIGN KEY (last_event_id, subscriber_id)
        REFERENCES subscriber_events (event_id, subscriber_id)
) WITH (
    fillfactor = 80,
    autovacuum_vacuum_scale_factor = 0.02,
    autovacuum_analyze_scale_factor = 0.05
);


-- =============================================================================
-- subscriber_identity_risk_profile — composite identity score across all taxonomies
-- =============================================================================
-- One row per subscriber, upserted by storage/profile_repo.py after each scored
-- event. auth_score / login_score / wallet_score hold each taxonomy's effective
-- score (last_blended_score + escalation_score) at the last write.
-- highest_risk_level only ever increases.
-- profile_status here is the profile's maturity/review state; it is unrelated to
-- subscriber_events.profile_update_status (background update step).
--
-- Updated on every event (hottest row per subscriber), so fillfactor is lowered
-- for HOT updates. The only index is partial on cross_service_flag, which
-- changes rarely, so HOT still works for nearly all updates.
-- =============================================================================
CREATE TABLE IF NOT EXISTS subscriber_identity_risk_profile (
    subscriber_id               UUID          NOT NULL,
    composite_score             NUMERIC(5,2)  NOT NULL DEFAULT 0,
    previous_composite_score    NUMERIC(5,2),
    risk_trend                  VARCHAR(10)   NOT NULL,   -- RISING | STABLE | FALLING | NEW
    auth_score                  NUMERIC(5,2)  NOT NULL DEFAULT 0,
    login_score                 NUMERIC(5,2)  NOT NULL DEFAULT 0,
    wallet_score                NUMERIC(5,2)  NOT NULL DEFAULT 0,
    cross_service_flag          BOOLEAN       NOT NULL DEFAULT FALSE,
    cross_service_flag_reason   VARCHAR(64),
    cross_service_flag_at       TIMESTAMPTZ,
    effective_events            NUMERIC(8,3)  NOT NULL DEFAULT 0,   -- decayed event count (N_eff)
    confidence                  NUMERIC(4,3)  NOT NULL DEFAULT 0,   -- 0.000 - 1.000
    profile_status              VARCHAR(20)   NOT NULL,   -- PROVISIONAL | ESTABLISHED | UNDER_REVIEW
    contributing_factors        JSONB,                    -- ranked per-service breakdown
    total_events                INTEGER       NOT NULL DEFAULT 0,
    highest_risk_level          VARCHAR(10)   NOT NULL,
    last_event_time             TIMESTAMPTZ,
    updated_at                  TIMESTAMPTZ   NOT NULL DEFAULT NOW(),

    CONSTRAINT subscriber_identity_risk_profile_pkey PRIMARY KEY (subscriber_id)
) WITH (
    fillfactor = 80,
    autovacuum_vacuum_scale_factor = 0.02,
    autovacuum_analyze_scale_factor = 0.05
);

-- cross-service flag panel: the flagged set is tiny, so the score sort needs no
-- index. Keyed on subscriber_id (never changes) so score updates stay HOT.
CREATE INDEX IF NOT EXISTS idx_subscriber_identity_risk_profile_cross_flag
    ON subscriber_identity_risk_profile (subscriber_id)
    WHERE cross_service_flag;


-- =============================================================================
-- fraud_sessions — durable audit copy of Redis session state
-- =============================================================================
-- One row per session_id, upserted by service/session_service.py after each
-- scored event. Counters come from the Redis session state; session_risk_level
-- is derived in that upsert. session_id is a logical reference to
-- subscriber_events.session_id (no FK on purpose: this is a best-effort write).
--
-- No fillfactor tweak: idx_fraud_sessions_last_event_at is on a column that
-- changes on every upsert, so these updates can't be HOT anyway. The index is
-- needed for the sessions panel ordering.
-- =============================================================================
CREATE TABLE IF NOT EXISTS fraud_sessions (
    session_id          UUID         NOT NULL,
    subscriber_id       UUID         NOT NULL,
    event_count         INTEGER      NOT NULL DEFAULT 0,
    high_event_count    INTEGER      NOT NULL DEFAULT 0,
    has_critical        BOOLEAN      NOT NULL DEFAULT FALSE,
    max_score           INTEGER      NOT NULL DEFAULT 0,
    session_risk_level  VARCHAR(10)  NOT NULL,
    first_event_at      TIMESTAMPTZ  NOT NULL,
    last_event_at       TIMESTAMPTZ  NOT NULL,
    updated_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),

    CONSTRAINT fraud_sessions_pkey PRIMARY KEY (session_id)
) WITH (
    autovacuum_vacuum_scale_factor = 0.02,
    autovacuum_analyze_scale_factor = 0.05
);

-- sessions panel: newest activity first
CREATE INDEX IF NOT EXISTS idx_fraud_sessions_last_event_at
    ON fraud_sessions (last_event_at DESC);


-- =============================================================================
-- ip_reputation — manually managed blocklist, mirrored into Redis at startup
-- =============================================================================
-- One row per IP. Unflagging sets is_active = FALSE and records who/when; the
-- row is kept for audit. Re-flagging reactivates it and overwrites reason /
-- flagged_by / flagged_at and clears unflagged_by / unflagged_at, so only the
-- latest flag/unflag cycle is kept.
-- flagged_by / unflagged_by are portal users (e-mail is joined in on read).
-- src_ip is the canonical text from core/ip.py normalize_ip(): scoped IPv6 is
-- rejected and IPv4-mapped IPv6 becomes IPv4, so the longest value is 39 chars.
-- =============================================================================
CREATE TABLE IF NOT EXISTS ip_reputation (
    src_ip        VARCHAR(39)   NOT NULL,   -- IPv4 or IPv6 text (max 39)
    flag_reason   VARCHAR(100)  NOT NULL,   -- matches IPFlagRequest.reason max_length
    flagged_by    UUID          NOT NULL,
    flagged_at    TIMESTAMPTZ   NOT NULL DEFAULT NOW(),
    unflagged_by  UUID,
    unflagged_at  TIMESTAMPTZ,
    is_active     BOOLEAN       NOT NULL DEFAULT TRUE,

    CONSTRAINT ip_reputation_pkey PRIMARY KEY (src_ip),
    CONSTRAINT ip_reputation_flagged_by_fkey
        FOREIGN KEY (flagged_by) REFERENCES portal_users (id),
    CONSTRAINT ip_reputation_unflagged_by_fkey
        FOREIGN KEY (unflagged_by) REFERENCES portal_users (id),
    CONSTRAINT ip_reputation_unflag_state
        CHECK (is_active = (unflagged_at IS NULL)
               AND (unflagged_by IS NULL) = (unflagged_at IS NULL))
);


-- =============================================================================
-- subscriber_feature_baseline — Welford's online mean/variance per subscriber/service/feature
-- =============================================================================
-- One row per (subscriber_id, service, feature_name), created on the first
-- observation and updated in place by storage/baseline_repo.py.
--   mean / m2    — running mean and sum of squared deviations (Welford)
--   sample_count — observations so far; std_dev = sqrt(m2 / (n - 1)) for n >= 2
-- No FK on subscriber_id: there is no subscribers table, and baselines are written
-- asynchronously, possibly before the identity profile row exists.
-- service is lower-case, same as subscriber_events.service. Non-finite values are
-- filtered out in baseline_repo.upsert_baselines_for_event.
--
-- Highest write count in the schema (one upsert per numeric feature per event),
-- all in-place updates of non-indexed columns, so fillfactor is lowered to keep
-- them HOT. No secondary indexes, on purpose.
-- =============================================================================
CREATE TABLE IF NOT EXISTS subscriber_feature_baseline (
    subscriber_id    UUID              NOT NULL,
    service          VARCHAR(10)       NOT NULL,
    feature_name     VARCHAR(50)       NOT NULL,
    mean             DOUBLE PRECISION  NOT NULL,
    m2               DOUBLE PRECISION  NOT NULL,
    sample_count     INTEGER           NOT NULL,
    updated_at       TIMESTAMPTZ       NOT NULL DEFAULT NOW(),

    CONSTRAINT subscriber_feature_baseline_pkey
        PRIMARY KEY (subscriber_id, service, feature_name)
) WITH (
    fillfactor = 80,
    autovacuum_vacuum_scale_factor = 0.02,
    autovacuum_analyze_scale_factor = 0.05
);


-- =============================================================================
-- service_deviation_config — per-service z-score tolerance for baselines
-- =============================================================================
-- Read by storage/baseline_repo.py fetch_service_tolerance(). feature_name '*'
-- is the service's default tolerance; a specific feature_name overrides it for
-- that feature. Edited by hand (no API); set enabled = FALSE to switch a row off.
-- service is lower-case, same as subscriber_events.service.
-- CHECKs are kept here because nothing in code validates hand-edited rows.
-- =============================================================================
CREATE TABLE IF NOT EXISTS service_deviation_config (
    service          VARCHAR(10)   NOT NULL,
    feature_name     VARCHAR(50)   NOT NULL,   -- '*' = service default
    tolerance_sigma  NUMERIC(4,2)  NOT NULL,
    enabled          BOOLEAN       NOT NULL DEFAULT TRUE,

    CONSTRAINT service_deviation_config_pkey
        PRIMARY KEY (service, feature_name),
    CONSTRAINT service_deviation_config_service_check
        CHECK (service IN ('auth', 'login', 'wallet')),
    CONSTRAINT service_deviation_config_feature_name_check
        CHECK (feature_name = '*' OR feature_name ~ '^[a-z][a-z0-9_]*$'),
    CONSTRAINT service_deviation_config_sigma_check
        CHECK (tolerance_sigma > 0 AND tolerance_sigma <= 10)
);

INSERT INTO service_deviation_config (service, feature_name, tolerance_sigma) VALUES
    ('auth',   '*', 2.5),
    ('login',  '*', 2.0),
    ('wallet', '*', 2.0)
ON CONFLICT (service, feature_name) DO NOTHING;

-- =============================================================================
-- Verification
-- =============================================================================
DO $$
BEGIN
    ASSERT (SELECT COUNT(*) FROM information_schema.tables
            WHERE table_name = 'portal_users') = 1, 'portal_users table missing';
    ASSERT (SELECT COUNT(*) FROM information_schema.tables
            WHERE table_name = 'password_reset_tokens') = 1, 'password_reset_tokens table missing';
    ASSERT (SELECT COUNT(*) FROM information_schema.tables
            WHERE table_name = 'subscriber_events') = 1, 'subscriber_events table missing';
    ASSERT (SELECT COUNT(*) FROM information_schema.tables
            WHERE table_name = 'event_decisions') = 1, 'event_decisions table missing';
    ASSERT (SELECT COUNT(*) FROM information_schema.tables
            WHERE table_name = 'fraud_action_outcomes') = 1, 'fraud_action_outcomes table missing';
    ASSERT (SELECT COUNT(*) FROM information_schema.tables
            WHERE table_name = 'subscriber_service_risk_profile') = 1, 'subscriber_service_risk_profile table missing';
    ASSERT (SELECT COUNT(*) FROM information_schema.tables
            WHERE table_name = 'subscriber_identity_risk_profile') = 1, 'subscriber_identity_risk_profile table missing';
    ASSERT (SELECT COUNT(*) FROM information_schema.tables
            WHERE table_name = 'fraud_sessions') = 1, 'fraud_sessions table missing';
    ASSERT (SELECT COUNT(*) FROM information_schema.tables
            WHERE table_name = 'ip_reputation') = 1, 'ip_reputation table missing';
    ASSERT (SELECT COUNT(*) FROM information_schema.tables
            WHERE table_name = 'subscriber_feature_baseline') = 1, 'subscriber_feature_baseline table missing';
    ASSERT (SELECT COUNT(*) FROM information_schema.tables
            WHERE table_name = 'service_deviation_config') = 1, 'service_deviation_config table missing';

    -- subscriber_events
    ASSERT (SELECT COUNT(*) FROM information_schema.columns
            WHERE table_name = 'subscriber_events' AND column_name = 'success') = 1,
           'success column missing on subscriber_events';
    ASSERT (SELECT COUNT(*) FROM information_schema.columns
            WHERE table_name = 'subscriber_events'
              AND column_name IN ('id','event_type','source')) = 0,
           'id/event_type/source must not exist on subscriber_events';
    ASSERT (SELECT COUNT(*) FROM information_schema.columns
            WHERE table_name = 'subscriber_events'
              AND column_name IN ('service','service_sub_method','subscriber_id',
                                  'event_failure_reason')) = 4,
           'renamed columns missing on subscriber_events';
    ASSERT (SELECT COUNT(*) FROM information_schema.columns
              WHERE table_name = 'subscriber_events' AND data_type = 'uuid'
                AND column_name IN ('event_id','correlation_id','transaction_id',
                                    'session_id','request_id','subscriber_id')) = 6,
           'subscriber_events ID columns must be UUID';
    ASSERT (SELECT COUNT(*) FROM pg_indexes
            WHERE indexname IN ('idx_subscriber_events_created_at',
                    'idx_subscriber_events_exception_code',
                    'idx_subscriber_events_failed')) = 3,
           'subscriber_events indexes missing';
    ASSERT (SELECT COUNT(*) FROM pg_constraint
            WHERE conname = 'subscriber_events_failed_has_reason') = 1,
           'subscriber_events_failed_has_reason constraint missing';
    ASSERT (SELECT COUNT(*) FROM information_schema.columns
            WHERE table_name = 'subscriber_events'
              AND column_name IN ('status','event_failure_reason',
                                  'profile_update_status','baseline_update_status')) = 4,
           'status columns missing on subscriber_events';
    ASSERT (SELECT COUNT(*) FROM information_schema.columns
            WHERE table_name = 'subscriber_events'
              AND column_name IN ('profile_status','baseline_status')) = 0,
           'old profile_status/baseline_status columns must not exist on subscriber_events';
    ASSERT (SELECT COUNT(*) FROM pg_trigger
            WHERE tgname IN ('trg_subscriber_events_append_only','trg_subscriber_events_no_truncate',
                             'trg_subscriber_events_immutable','trg_subscriber_events_no_delete')) = 4,
           'subscriber_events guard triggers missing';
    ASSERT (SELECT COUNT(*) FROM information_schema.columns
            WHERE table_name = 'subscriber_events'
              AND column_name = 'subscriber_type') = 1,
           'subscriber_type column missing on subscriber_events';
    ASSERT (SELECT COUNT(*) FROM information_schema.columns
            WHERE table_name = 'subscriber_events'
              AND column_name IN ('role','actor_type')) = 0,
           'role/actor_type must not exist on subscriber_events';
    ASSERT (SELECT COUNT(*) FROM pg_constraint
            WHERE conname = 'subscriber_events_subscriber_type_check') = 1,
           'subscriber_type check constraint missing';

    -- event_decisions
    ASSERT (SELECT COUNT(*) FROM information_schema.columns
            WHERE table_name = 'event_decisions'
              AND column_name IN ('service','subscriber_id')) = 2,
           'renamed columns missing on event_decisions';
    ASSERT (SELECT COUNT(*) FROM information_schema.columns
            WHERE table_name = 'event_decisions'
              AND column_name IN ('exception_score','session_amplifier',
                                  'pre_profile_score','profile_amplifier')) = 4,
           'score columns missing on event_decisions';
    ASSERT (SELECT COUNT(*) FROM information_schema.columns
            WHERE table_name = 'event_decisions' AND data_type = 'uuid'
              AND column_name IN ('event_id','subscriber_id')) = 2,
           'event_decisions event_id/subscriber_id must be UUID';
    ASSERT (SELECT COUNT(*) FROM pg_constraint
            WHERE conname IN ('event_decisions_event_id_fkey',
                              'event_decisions_risk_level_check')) = 2,
           'event_decisions constraints missing';
    ASSERT (SELECT COUNT(*) FROM pg_indexes
            WHERE indexname IN ('idx_event_decisions_created_at',
                                'idx_event_decisions_service_created',
                                'idx_event_decisions_risk_level_created',
                                'idx_event_decisions_subscriber_created',
                                'idx_event_decisions_flagged_ip')) = 5,
           'event_decisions indexes missing';
    ASSERT (SELECT COUNT(*) FROM pg_trigger
            WHERE tgname IN ('trg_event_decisions_append_only','trg_event_decisions_no_truncate')) = 2,
           'event_decisions append-only triggers missing';

    -- subscriber_service_risk_profile and subscriber_identity_risk_profile
    ASSERT (SELECT COUNT(*) FROM information_schema.columns
            WHERE table_name = 'subscriber_service_risk_profile'
              AND column_name IN ('subscriber_id','service')) = 2,
           'subscriber_id/service columns missing on subscriber_service_risk_profile';
    ASSERT (SELECT COUNT(*) FROM information_schema.columns
            WHERE table_name = 'subscriber_service_risk_profile'
              AND column_name IN ('escalation_score','escalation_updated_at')) = 2,
           'escalation columns missing on subscriber_service_risk_profile';
    ASSERT (SELECT COUNT(*) FROM information_schema.columns
            WHERE table_name = 'subscriber_identity_risk_profile'
              AND column_name = 'subscriber_id') = 1,
           'subscriber_id column missing on subscriber_identity_risk_profile';
    ASSERT (SELECT COUNT(*) FROM information_schema.columns
            WHERE table_name = 'subscriber_identity_risk_profile'
              AND column_name IN ('previous_composite_score','risk_trend',
                                  'effective_events','confidence',
                                  'profile_status','contributing_factors')) = 6,
           'trend/confidence/contributing_factors columns missing on subscriber_identity_risk_profile';
    ASSERT (SELECT COUNT(*) FROM pg_indexes
            WHERE indexname = 'idx_subscriber_identity_risk_profile_cross_flag') = 1,
           'idx_subscriber_identity_risk_profile_cross_flag index missing';

    -- fraud_sessions
    ASSERT (SELECT COUNT(*) FROM pg_indexes
            WHERE indexname = 'idx_fraud_sessions_last_event_at') = 1,
           'idx_fraud_sessions_last_event_at index missing';
    ASSERT (SELECT COUNT(*) FROM information_schema.columns
            WHERE table_name = 'fraud_sessions'
              AND column_name = 'subscriber_id') = 1,
           'subscriber_id column missing on fraud_sessions';

    -- fraud_action_outcomes
    ASSERT (SELECT COUNT(*) FROM information_schema.columns
            WHERE table_name = 'fraud_action_outcomes'
              AND column_name IN ('subscriber_id','service')) = 2,
           'subscriber_id/service columns missing on fraud_action_outcomes';

    -- portal users: approval workflow
    ASSERT (SELECT COUNT(*) FROM information_schema.columns
            WHERE table_name = 'portal_users'
              AND column_name IN ('status','reviewed_by','reviewed_at')) = 3,
           'status/reviewed_by/reviewed_at columns missing on portal_users';
    ASSERT (SELECT COUNT(*) FROM information_schema.columns
            WHERE table_name = 'portal_users'
              AND column_name IN ('password_hash','updated_at')) = 2,
           'password_hash/updated_at columns missing on portal_users';
    ASSERT (SELECT is_nullable FROM information_schema.columns
            WHERE table_name = 'portal_users' AND column_name = 'role') = 'YES',
           'portal_users.role must be nullable (NULL until approval)';
    ASSERT (SELECT COUNT(*) FROM pg_constraint
            WHERE conname IN ('portal_users_role_iff_approved',
                              'portal_users_rejection_reason_check',
                              'portal_users_reviewed_pair')) = 3,
           'portal_users CHECK constraints missing';
    ASSERT (SELECT COUNT(*) FROM pg_trigger
            WHERE tgname = 'trg_portal_users_updated_at') = 1,
           'trg_portal_users_updated_at trigger missing';
    ASSERT (SELECT COUNT(*) FROM pg_indexes
            WHERE indexname = 'uq_portal_users_single_superadmin') = 1,
           'uq_portal_users_single_superadmin index missing';

    -- portal users: e-mail delivery tracking
    ASSERT (SELECT COUNT(*) FROM information_schema.columns
            WHERE table_name = 'portal_users'
              AND column_name IN ('rejection_reason','email_kind','email_status',
                                  'email_attempts','email_error',
                                  'email_queued_at','email_sent_at')) = 7,
           'e-mail delivery columns missing on portal_users';
    ASSERT (SELECT COUNT(*) FROM pg_constraint
            WHERE conname = 'portal_users_email_kind_status_pair') = 1,
           'portal_users e-mail constraint missing';
    ASSERT (SELECT COUNT(*) FROM pg_indexes
            WHERE indexname = 'idx_portal_users_email_due') = 1,
           'idx_portal_users_email_due index missing';

    -- password_reset_tokens
    ASSERT (SELECT COUNT(*) FROM pg_constraint
            WHERE conname = 'password_reset_expiry_check') = 1,
           'password_reset_tokens CHECK constraint missing';
    ASSERT (SELECT COUNT(*) FROM pg_indexes
            WHERE indexname IN ('idx_password_reset_tokens_user_created',
                                'idx_password_reset_tokens_expires_at',
                                'uq_password_reset_tokens_one_active_per_user')) = 3,
        'password_reset_tokens indexes missing';

    -- service_deviation_config
    ASSERT (SELECT COUNT(*) FROM information_schema.columns
            WHERE table_name = 'service_deviation_config'
              AND column_name = 'service') = 1,
           'service column missing on service_deviation_config';
    ASSERT (SELECT COUNT(*) FROM pg_constraint
            WHERE conname IN ('service_deviation_config_pkey','service_deviation_config_service_check',
                              'service_deviation_config_feature_name_check',
                              'service_deviation_config_sigma_check')) = 4,
           'service_deviation_config constraints missing';

    RAISE NOTICE 'Full schema created and verified all the 11 tables.';
END $$;

COMMIT;