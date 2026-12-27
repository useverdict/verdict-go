-- Parameters: ["alice","overview"]

SELECT (EXISTS (
    SELECT 1
    FROM "project_documents" AS belongs_to_row
    JOIN (
      SELECT project_roles_row."project_id"::text COLLATE "C"
      FROM "project_roles" AS project_roles_row
      WHERE project_roles_row."actor_id" = $1::text
      AND project_roles_row."project_id" IS NOT NULL
      AND project_roles_row."role" IN ('viewer', 'editor')
    ) AS can_read_row("project") ON can_read_row."project" COLLATE "C" = belongs_to_row."project_id"
    WHERE belongs_to_row."document_id" = $2::text
    AND NOT EXISTS (
      SELECT 1
      FROM (
        SELECT 1
        FROM "document_blocks" AS document_blocks_row
        WHERE document_blocks_row."actor_id" = $1::text
        AND document_blocks_row."document_id" = $2::text
      ) AS blocked_row(unit)
    )
  )) AS result
