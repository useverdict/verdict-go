-- Parameters: ["one"]

SELECT allowed.value AS "value"
FROM (
  SELECT DISTINCT document_row."id" AS value
  FROM "memberships" AS member_row
  JOIN "teams" AS team_row ON team_row."team" COLLATE "C" = member_row."team"
  JOIN "documents" AS document_row ON document_row."org" COLLATE "C" = team_row."org"
  WHERE member_row."actor" = $1::text
  AND document_row."id" IS NOT NULL
  AND member_row."role" IN ('editor', 'admin')
) AS allowed
