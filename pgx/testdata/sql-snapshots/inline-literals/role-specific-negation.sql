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
WHERE member_row.c2 COLLATE "C" = 'editor'
AND NOT EXISTS (
  SELECT 1
  FROM (
    SELECT DISTINCT blocked_row."id" COLLATE "C"
    FROM "blocks" AS blocked_row
    WHERE blocked_row."id" IS NOT NULL
  ) AS blocked_row(c0)
  WHERE blocked_row.c0 COLLATE "C" = document_row.c0
)
UNION ALL
SELECT 'identity:Document'::text AS t0_tag, document_row_2.c0 AS t0_value
FROM (
  SELECT DISTINCT member_row_2."actor" COLLATE "C", member_row_2."team" COLLATE "C", member_row_2."role" COLLATE "C"
  FROM "memberships" AS member_row_2
  WHERE member_row_2."team" IS NOT NULL
  AND member_row_2."role" IS NOT NULL
  AND member_row_2."actor" = $1::text
) AS member_row_2(c0, c1, c2)
JOIN (
  SELECT DISTINCT team_row_2."team" COLLATE "C", team_row_2."org" COLLATE "C"
  FROM "teams" AS team_row_2
  WHERE team_row_2."team" IS NOT NULL
  AND team_row_2."org" IS NOT NULL
) AS team_row_2(c0, c1) ON team_row_2.c0 COLLATE "C" = member_row_2.c1
JOIN (
  SELECT DISTINCT document_row_2."id" COLLATE "C", document_row_2."org" COLLATE "C"
  FROM "documents" AS document_row_2
  WHERE document_row_2."id" IS NOT NULL
  AND document_row_2."org" IS NOT NULL
) AS document_row_2(c0, c1) ON document_row_2.c1 COLLATE "C" = team_row_2.c1
WHERE member_row_2.c2 COLLATE "C" = 'admin'
