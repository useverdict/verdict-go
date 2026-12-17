-- name: ListReadable :many
SELECT d.id
FROM sqlc_documents AS d
WHERE verdict.is_authorized(User(sqlc.arg(actor_id)), 'read', Document(d.id),
    organization => sqlc.arg(organization_id))
ORDER BY d.id;

-- name: ListReadableCorrelated :many
SELECT d.id
FROM sqlc_documents AS d
WHERE verdict.is_authorized(User(sqlc.arg(actor_id)), 'read', Document(d.id),
    organization => sqlc.arg(organization_id), correlated => true)
ORDER BY d.id;

-- name: ListReadableIn :many
SELECT d.id
FROM sqlc_documents AS d
WHERE d.id IN verdict.authorized_ids(User(sqlc.arg(actor_id)), 'read', Document,
    organization => sqlc.arg(organization_id))
ORDER BY d.id;

-- name: ListReadableJoin :many
SELECT d.id
FROM sqlc_documents AS d
JOIN verdict.authorized_ids(User(sqlc.arg(actor_id)), 'read', Document,
    organization => Organization(sqlc.arg(organization_id))) AS permitted(id)
    ON permitted.id = d.id
ORDER BY d.id;

-- name: ListReadableDetails :many
SELECT d.id,
    verdict.is_authorized(User(sqlc.arg(actor_id)), 'edit', Document(d.id),
        organization => sqlc.arg(organization_id))::boolean AS can_edit,
    CASE WHEN verdict.is_authorized(User(sqlc.arg(actor_id)), 'describe', Document(d.id))
        THEN true ELSE false END AS can_describe,
    parent.id AS readable_parent_id
FROM sqlc_documents AS d
LEFT JOIN sqlc_documents AS parent ON parent.id = d.parent_id
    AND verdict.is_authorized(User(sqlc.arg(actor_id)), 'read', Document(parent.id),
        organization => sqlc.arg(organization_id), correlated => true)
WHERE verdict.is_authorized(User(sqlc.arg(actor_id)), 'read', Document(d.id),
    organization => sqlc.arg(organization_id))
ORDER BY d.id;

-- name: ListReadableTree :many
WITH RECURSIVE walk(id) AS (
    SELECT root.id
    FROM sqlc_documents AS root
    WHERE root.parent_id IS NULL
      AND verdict.is_authorized(User(sqlc.arg(actor_id)), 'read', Document(root.id),
          organization => sqlc.arg(organization_id))
    UNION
    SELECT child.id
    FROM sqlc_documents AS child
    JOIN walk ON walk.id = child.parent_id
    WHERE verdict.is_authorized(User(sqlc.arg(actor_id)), 'read', Document(child.id),
        organization => sqlc.arg(organization_id))
)
SELECT id FROM walk ORDER BY id;

-- name: ListServiceReadable :many
SELECT d.id
FROM sqlc_documents AS d
WHERE verdict.is_authorized(ServiceAccount(sqlc.arg(service_id)), 'read', Document(d.id),
    organization => sqlc.arg(organization_id))
ORDER BY d.id;

-- name: ListReaders :many
SELECT DISTINCT g.actor_id
FROM sqlc_document_grants AS g
WHERE verdict.is_authorized(User(g.actor_id), 'read', Document(sqlc.arg(document_id)),
    organization => g.organization_id, correlated => true)
ORDER BY g.actor_id;

-- name: ListReadFanout :many
SELECT u.id AS actor_id, d.id AS document_id
FROM sqlc_users AS u
CROSS JOIN sqlc_documents AS d
WHERE verdict.is_authorized(User(u.id), 'read', Document(d.id),
    organization => sqlc.arg(organization_id))
ORDER BY u.id, d.id;

-- name: ListAuditable :many
SELECT d.id
FROM sqlc_documents AS d
WHERE verdict.is_authorized(User(sqlc.arg(actor_id)), 'audit', Document(d.id::uuid),
    organization => sqlc.arg(organization_id))
ORDER BY d.id;
