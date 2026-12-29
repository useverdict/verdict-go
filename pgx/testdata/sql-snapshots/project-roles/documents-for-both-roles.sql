-- Parameters: ["dana"]

SELECT 'identity:Document'::text AS t0_tag, belongs_to_row.c0 AS t0_value
FROM (
  SELECT DISTINCT project_documents_row."document_id"::text COLLATE "C", project_documents_row."project_id"::text COLLATE "C"
  FROM "project_documents" AS project_documents_row
  WHERE project_documents_row."document_id" IS NOT NULL
  AND project_documents_row."project_id" IS NOT NULL
) AS belongs_to_row(c0, c1)
JOIN (
  SELECT role_row.c1
  FROM (
    SELECT DISTINCT project_roles_row."project_id"::text COLLATE "C", project_roles_row."role"::text COLLATE "C"
    FROM "project_roles" AS project_roles_row
    WHERE project_roles_row."actor_id" = $1::text
    AND project_roles_row."project_id" IS NOT NULL
    AND project_roles_row."role" IN ('viewer', 'editor')
  ) AS role_row(c1, c2)
) AS can_read_row("project") ON can_read_row."project" = belongs_to_row.c1
WHERE NOT EXISTS (
  SELECT 1
  FROM (
    SELECT document_blocks_row."document_id"::text COLLATE "C"
    FROM "document_blocks" AS document_blocks_row
    WHERE document_blocks_row."actor_id" = $1::text
    AND document_blocks_row."document_id" IS NOT NULL
  ) AS blocked_row(c1)
  WHERE blocked_row.c1 = belongs_to_row.c0
)
