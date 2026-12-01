-- 073_share_out.sql — Share Out R1.0 (additive, idempotent).
-- Applied at runtime by server/shareOut/schema.js ONLY when SHARE_OUT_ENABLED is on;
-- this file mirrors it for the record / manual application.
-- Rollback: DROP TABLE IF EXISTS share_out_events, share_out_audit, share_out_links CASCADE; DROP FUNCTION IF EXISTS fn_share_out_asset_immutable();

CREATE TABLE IF NOT EXISTS share_out_links (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    alias           VARCHAR(64) NOT NULL,
    alias_lower     VARCHAR(64) NOT NULL,
    title           VARCHAR(200) NOT NULL,
    subtitle        VARCHAR(300),
    visibility      VARCHAR(16) NOT NULL DEFAULT 'public' CHECK (visibility IN ('public','protected')),
    status          VARCHAR(16) NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT','PUBLISHED','REVOKED','DELETED')),
    media_kind      VARCHAR(8)  CHECK (media_kind IN ('pdf','mp4')),
    media_key       TEXT,
    media_size      BIGINT,
    media_sha256    CHAR(64),
    media_state     VARCHAR(16) NOT NULL DEFAULT 'NONE' CHECK (media_state IN ('NONE','PENDING','VERIFYING','READY','REJECTED')),
    media_reject_reason TEXT,
    media_original_name VARCHAR(255),
    thumb_key       TEXT,
    thumb_sha256    CHAR(64),
    thumb_state     VARCHAR(16) NOT NULL DEFAULT 'NONE' CHECK (thumb_state IN ('NONE','PENDING','VERIFYING','READY','REJECTED')),
    allow_download  BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at      TIMESTAMPTZ,
    notify_first_access BOOLEAN NOT NULL DEFAULT FALSE,
    first_access_at TIMESTAMPTZ,
    cleared_for_public BOOLEAN NOT NULL DEFAULT FALSE,
    created_by      VARCHAR(64) NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    published_at    TIMESTAMPTZ,
    revoked_at      TIMESTAMPTZ,
    deleted_at      TIMESTAMPTZ
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_share_out_alias_lower ON share_out_links (alias_lower);

CREATE OR REPLACE FUNCTION fn_share_out_asset_immutable() RETURNS trigger AS $$
 BEGIN
    IF OLD.published_at IS NOT NULL AND (
         NEW.media_key IS DISTINCT FROM OLD.media_key OR
         NEW.media_sha256 IS DISTINCT FROM OLD.media_sha256 OR
         NEW.media_kind IS DISTINCT FROM OLD.media_kind OR
         NEW.alias_lower IS DISTINCT FROM OLD.alias_lower) THEN
        RAISE EXCEPTION 'share_out published snapshot is immutable';
    END IF;
    RETURN NEW;
 END $$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_share_out_asset_immutable ON share_out_links;

CREATE TRIGGER trg_share_out_asset_immutable BEFORE UPDATE ON share_out_links
    FOR EACH ROW EXECUTE FUNCTION fn_share_out_asset_immutable();

CREATE TABLE IF NOT EXISTS share_out_audit (
    id          BIGSERIAL PRIMARY KEY,
    link_id     UUID,
    action      VARCHAR(40) NOT NULL,
    actor_id    VARCHAR(64) NOT NULL,
    detail      JSONB,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_share_out_audit_link ON share_out_audit (link_id, created_at DESC);

CREATE TABLE IF NOT EXISTS share_out_events (
    id          BIGSERIAL PRIMARY KEY,
    link_id     UUID NOT NULL REFERENCES share_out_links(id) ON DELETE CASCADE,
    event_type  VARCHAR(24) NOT NULL,
    session_id  VARCHAR(40),
    is_bot      BOOLEAN NOT NULL DEFAULT FALSE,
    device      VARCHAR(12),
    country     CHAR(2),
    value_num   NUMERIC,
    recipient   VARCHAR(255),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_share_out_events_link ON share_out_events (link_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_share_out_events_created ON share_out_events (created_at);
