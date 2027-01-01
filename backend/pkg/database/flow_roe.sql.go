package database

import (
	"context"
	"encoding/json"
	"time"
)

// FlowRoE is one immutable, versioned Rules of Engagement row for a flow.
// Hand-written in sqlc generated style from sqlc/models/flow_roe.sql;
// regenerate with sqlc when available.
type FlowRoE struct {
	ID        int64           `json:"id"`
	FlowID    int64           `json:"flow_id"`
	Version   int32           `json:"version"`
	Roe       json.RawMessage `json:"roe"`
	CreatedBy int64           `json:"created_by"`
	CreatedAt time.Time       `json:"created_at"`
}

const createFlowRoE = `-- name: CreateFlowRoE :one
INSERT INTO flow_roe (flow_id, version, roe, created_by)
VALUES ($1, $2, $3, $4)
RETURNING id, flow_id, version, roe, created_by, created_at
`

type CreateFlowRoEParams struct {
	FlowID    int64           `json:"flow_id"`
	Version   int32           `json:"version"`
	Roe       json.RawMessage `json:"roe"`
	CreatedBy int64           `json:"created_by"`
}

func (q *Queries) CreateFlowRoE(ctx context.Context, arg CreateFlowRoEParams) (FlowRoE, error) {
	row := q.db.QueryRowContext(ctx, createFlowRoE, arg.FlowID, arg.Version, arg.Roe, arg.CreatedBy)
	var i FlowRoE
	err := row.Scan(&i.ID, &i.FlowID, &i.Version, &i.Roe, &i.CreatedBy, &i.CreatedAt)
	return i, err
}

const listFlowRoEVersions = `-- name: ListFlowRoEVersions :many
SELECT id, flow_id, version, roe, created_by, created_at
FROM flow_roe
WHERE flow_id = $1
ORDER BY version DESC
`

func (q *Queries) ListFlowRoEVersions(ctx context.Context, flowID int64) ([]FlowRoE, error) {
	rows, err := q.db.QueryContext(ctx, listFlowRoEVersions, flowID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []FlowRoE
	for rows.Next() {
		var i FlowRoE
		if err := rows.Scan(&i.ID, &i.FlowID, &i.Version, &i.Roe, &i.CreatedBy, &i.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, i)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, nil
}

const getLatestFlowRoE = `-- name: GetLatestFlowRoE :one
SELECT id, flow_id, version, roe, created_by, created_at
FROM flow_roe
WHERE flow_id = $1
ORDER BY version DESC
LIMIT 1
`

func (q *Queries) GetLatestFlowRoE(ctx context.Context, flowID int64) (FlowRoE, error) {
	row := q.db.QueryRowContext(ctx, getLatestFlowRoE, flowID)
	var i FlowRoE
	err := row.Scan(&i.ID, &i.FlowID, &i.Version, &i.Roe, &i.CreatedBy, &i.CreatedAt)
	return i, err
}
