-- Parameters: ["bob"]

SELECT 'identity:Document'::text AS t0_tag, belongs_to_row."document_id" COLLATE "C" AS t0_value
FROM (
  SELECT DISTINCT "document_id" COLLATE "C" AS "document_id", "project_id" COLLATE "C" AS "project_id"
  FROM "project_documents"
  WHERE "document_id" IS NOT NULL
  AND "project_id" IS NOT NULL
) AS belongs_to_row
JOIN (
  SELECT project_roles_row."actor_id" AS c0, project_roles_row."project_id" AS c1
  FROM (
    SELECT DISTINCT "actor_id" COLLATE "C" AS "actor_id", "project_id" COLLATE "C" AS "project_id", "role" COLLATE "C" AS "role"
    FROM "project_roles"
    WHERE "actor_id" IS NOT NULL
    AND "project_id" IS NOT NULL
    AND "role" IS NOT NULL
  ) AS project_roles_row
  WHERE project_roles_row."role" = 'viewer'
  UNION ALL
  SELECT project_roles_row_2."actor_id" AS c0, project_roles_row_2."project_id" AS c1
  FROM (
    SELECT DISTINCT "actor_id" COLLATE "C" AS "actor_id", "project_id" COLLATE "C" AS "project_id", "role" COLLATE "C" AS "role"
    FROM "project_roles"
    WHERE "actor_id" IS NOT NULL
    AND "project_id" IS NOT NULL
    AND "role" IS NOT NULL
  ) AS project_roles_row_2
  WHERE project_roles_row_2."role" = 'editor'
) AS can_read_row ON can_read_row.c1 COLLATE "C" = belongs_to_row."project_id"
WHERE can_read_row.c0 = $1::text
AND NOT EXISTS (
  SELECT 1
  FROM "document_blocks" AS blocked_row
  WHERE blocked_row."actor_id" = $1::text
  AND blocked_row."document_id" COLLATE "C" = belongs_to_row."document_id"
)
