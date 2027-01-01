-- Parameters: ["one"]

SELECT 'identity:Document'::text AS t0_tag, document_row.c0 AS t0_value
FROM (
  SELECT DISTINCT member_row."actor" COLLATE "C", member_row."team" COLLATE "C", member_row."role" COLLATE "C"
  FROM "memberships" AS member_row
  WHERE member_row."team" IS NOT NULL
  AND member_row."role" IS NOT NULL
  AND member_row."actor" = $1::text
) AS member_row(c0, c1, c2)
JOIN (
  SELECT DISTINCT team_row."team" COLLATE "C", team_row."org" COLLATE "C"
  FROM "teams" AS team_row
  WHERE team_row."team" IS NOT NULL
  AND team_row."org" IS NOT NULL
) AS team_row(c0, c1) ON team_row.c0 COLLATE "C" = member_row.c1
JOIN (
  SELECT DISTINCT document_row."id" COLLATE "C", document_row."org" COLLATE "C"
  FROM "documents" AS document_row
  WHERE document_row."id" IS NOT NULL
  AND document_row."org" IS NOT NULL
) AS document_row(c0, c1) ON document_row.c1 COLLATE "C" = team_row.c1
WHERE member_row.c2 IN ('editor', 'admin')
