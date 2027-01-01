-- Parameters: ["alice","overview"]

SELECT EXISTS (
  SELECT 1
  FROM "project_roles" AS role_row
  JOIN "project_documents" AS belongs_to_row ON belongs_to_row."project_id" COLLATE "C" = role_row."project_id"
  WHERE role_row."actor_id" = $1::text
  AND role_row."role" = 'editor'
  AND belongs_to_row."document_id" = $2::text
  AND NOT EXISTS (
    SELECT 1
    FROM "document_blocks" AS blocked_row
    WHERE blocked_row."actor_id" = $1::text
    AND blocked_row."document_id" = $2::text
  )
) AS result
