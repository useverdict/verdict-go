-- Parameters: ["one"]

WITH "document"(c0, c1) AS (
  SELECT DISTINCT documents_row."id"::text COLLATE "C", documents_row."org"::text COLLATE "C"
  FROM "documents" AS documents_row
  WHERE documents_row."id" IS NOT NULL
  AND documents_row."org" IS NOT NULL
),
"has_role"("role", "org") AS (
  SELECT member_row.c2, team_row.c1
  FROM (
    SELECT DISTINCT memberships_row."team"::text COLLATE "C", memberships_row."role"::text COLLATE "C"
    FROM "memberships" AS memberships_row
    WHERE memberships_row."actor" = $1::text
    AND memberships_row."team" IS NOT NULL
    AND memberships_row."role" IS NOT NULL
  ) AS member_row(c1, c2)
  JOIN (
    SELECT DISTINCT teams_row."team"::text COLLATE "C", teams_row."org"::text COLLATE "C"
    FROM "teams" AS teams_row
    WHERE teams_row."team" IS NOT NULL
    AND teams_row."org" IS NOT NULL
  ) AS team_row(c0, c1) ON team_row.c0 = member_row.c1
)
SELECT 'identity:Document'::text AS t0_tag, allow_row."doc" AS t0_value
FROM (
  SELECT document_row.c0
  FROM "has_role" AS has_role_row
  JOIN "document" AS document_row ON document_row.c1 = has_role_row."org"
  WHERE has_role_row."role" = 'editor'
  AND NOT EXISTS (
    SELECT 1
    FROM (
      SELECT blocks_row."id"::text COLLATE "C"
      FROM "blocks" AS blocks_row
      WHERE blocks_row."id" IS NOT NULL
    ) AS blocked_row(c0)
    WHERE blocked_row.c0 = document_row.c0
  )
  UNION ALL
  SELECT document_row_2.c0
  FROM "has_role" AS has_role_row_2
  JOIN "document" AS document_row_2 ON document_row_2.c1 = has_role_row_2."org"
  WHERE has_role_row_2."role" = 'admin'
) AS allow_row("doc")
