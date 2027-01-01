-- Parameters: ["dana"]

SELECT 'identity:Document'::text AS t0_tag, belongs_to_row.c0 AS t0_value
FROM (
  SELECT DISTINCT role_row."actor_id" COLLATE "C", role_row."project_id" COLLATE "C", role_row."role" COLLATE "C"
  FROM "project_roles" AS role_row
  WHERE role_row."project_id" IS NOT NULL
  AND role_row."role" IS NOT NULL
  AND role_row."actor_id" = $1::text
) AS role_row(c0, c1, c2)
JOIN (
  SELECT DISTINCT belongs_to_row."document_id" COLLATE "C", belongs_to_row."project_id" COLLATE "C"
  FROM "project_documents" AS belongs_to_row
  WHERE belongs_to_row."document_id" IS NOT NULL
  AND belongs_to_row."project_id" IS NOT NULL
) AS belongs_to_row(c0, c1) ON belongs_to_row.c1 COLLATE "C" = role_row.c1
WHERE role_row.c2 IN ('viewer', 'editor')
AND NOT EXISTS (
  SELECT 1
  FROM (
    SELECT DISTINCT blocked_row."actor_id" COLLATE "C", blocked_row."document_id" COLLATE "C"
    FROM "document_blocks" AS blocked_row
    WHERE blocked_row."document_id" IS NOT NULL
    AND blocked_row."actor_id" = $1::text
  ) AS blocked_row(c0, c1)
  WHERE blocked_row.c1 COLLATE "C" = belongs_to_row.c0
)
