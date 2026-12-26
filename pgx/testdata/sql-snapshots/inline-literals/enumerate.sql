-- Parameters: ["one"]

SELECT 'identity:Document'::text AS t0_tag, document_row.c0 AS t0_value
FROM (
  SELECT member_row.c2, team_row.c1
  FROM (
    SELECT DISTINCT memberships_row."team"::text COLLATE "C", memberships_row."role"::text COLLATE "C"
    FROM "memberships" AS memberships_row
    WHERE memberships_row."actor" = $1::text
    AND memberships_row."team" IS NOT NULL
    AND memberships_row."role" IN ('editor', 'admin')
  ) AS member_row(c1, c2)
  JOIN (
    SELECT DISTINCT teams_row."team"::text COLLATE "C", teams_row."org"::text COLLATE "C"
    FROM "teams" AS teams_row
    WHERE teams_row."team" IS NOT NULL
    AND teams_row."org" IS NOT NULL
  ) AS team_row(c0, c1) ON team_row.c0 = member_row.c1
) AS has_role_row("role", "org")
JOIN (
  SELECT DISTINCT documents_row."id"::text COLLATE "C", documents_row."org"::text COLLATE "C"
  FROM "documents" AS documents_row
  WHERE documents_row."id" IS NOT NULL
  AND documents_row."org" IS NOT NULL
) AS document_row(c0, c1) ON document_row.c1 = has_role_row."org"
