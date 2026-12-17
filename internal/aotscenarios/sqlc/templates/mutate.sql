-- name: UpdateDocument :one
UPDATE sqlc_documents AS d
SET title = sqlc.arg(title)
WHERE d.id = sqlc.arg(id)
    AND verdict.is_authorized(User(sqlc.arg(actor_id)), 'edit', Document(d.id),
        organization => sqlc.arg(organization_id))
RETURNING d.id;

-- name: DeleteDocument :one
DELETE FROM sqlc_documents AS d
WHERE d.id = sqlc.arg(id)
    AND verdict.is_authorized(User(sqlc.arg(actor_id)), 'edit', Document(d.id),
        organization => sqlc.arg(organization_id))
RETURNING d.id;

-- name: UpsertDocument :one
INSERT INTO sqlc_documents AS d (id, title)
VALUES (sqlc.arg(id), sqlc.arg(title))
ON CONFLICT (id) DO UPDATE SET title = excluded.title
WHERE verdict.is_authorized(User(sqlc.arg(actor_id)), 'edit', Document(d.id),
    organization => sqlc.arg(organization_id))
RETURNING d.id;
