-- Parameters: ["alice","overview"]

SELECT (EXISTS (
    SELECT 1
    FROM "project_documents" AS belongs_to_row
    JOIN "project_roles" AS role_row ON role_row."project_id" COLLATE "C" = belongs_to_row."project_id"
    WHERE belongs_to_row."document_id" = $2::text
    AND role_row."actor_id" = $1::text
    AND role_row."role" = 'editor'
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
