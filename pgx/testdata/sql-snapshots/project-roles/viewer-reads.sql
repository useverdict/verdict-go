-- Parameters: ["overview","alice"]

SELECT EXISTS (
  SELECT 1
  FROM "project_documents" AS belongs_to_row
  WHERE belongs_to_row."project_id" IS NOT NULL
  AND belongs_to_row."document_id" = $1::text
  AND EXISTS (
    SELECT 1
    FROM "project_roles" AS role_row
    WHERE role_row."actor_id" = $2::text
    AND role_row."project_id" COLLATE "C" = belongs_to_row."project_id"
    AND role_row."role" IN ('viewer', 'editor')
  )
  AND NOT EXISTS (
    SELECT 1
    FROM "document_blocks" AS blocked_row
    WHERE blocked_row."actor_id" = $2::text
    AND blocked_row."document_id" = $1::text
  )
) AS result
