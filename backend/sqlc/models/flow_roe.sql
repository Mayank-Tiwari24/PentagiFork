-- name: CreateFlowRoE :one
INSERT INTO flow_roe (flow_id, version, roe, created_by)
VALUES ($1, $2, $3, $4)
RETURNING id, flow_id, version, roe, created_by, created_at;

-- name: ListFlowRoEVersions :many
SELECT id, flow_id, version, roe, created_by, created_at
FROM flow_roe
WHERE flow_id = $1
ORDER BY version DESC;

-- name: GetLatestFlowRoE :one
SELECT id, flow_id, version, roe, created_by, created_at
FROM flow_roe
WHERE flow_id = $1
ORDER BY version DESC
LIMIT 1;
