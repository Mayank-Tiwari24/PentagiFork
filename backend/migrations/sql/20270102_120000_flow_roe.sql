-- +goose Up
-- +goose StatementBegin
-- Versioned Rules of Engagement per flow. Rows are immutable: a scope
-- change inserts a new version so every tool call stays auditable against
-- the exact boundary that was in force. The scope gate loads the active
-- version for the flow and falls back to env provisioning only when no
-- row exists.
CREATE TABLE IF NOT EXISTS flow_roe (
    id BIGSERIAL PRIMARY KEY,
    flow_id BIGINT NOT NULL REFERENCES flows(id) ON DELETE CASCADE,
    version INT NOT NULL,
    roe JSONB NOT NULL,
    created_by BIGINT NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (flow_id, version)
);

CREATE INDEX IF NOT EXISTS idx_flow_roe_flow_version ON flow_roe (flow_id, version DESC);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS flow_roe;
-- +goose StatementEnd
