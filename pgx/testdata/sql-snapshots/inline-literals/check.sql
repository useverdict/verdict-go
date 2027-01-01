-- Parameters: ["one","a"]

SELECT EXISTS (
  SELECT 1
  FROM "memberships" AS member_row
  JOIN "teams" AS team_row ON team_row."team" COLLATE "C" = member_row."team"
  JOIN "documents" AS document_row ON document_row."org" COLLATE "C" = team_row."org"
  WHERE member_row."actor" = $1::text
  AND document_row."id" = $2::text
  AND member_row."role" IN ('editor', 'admin')
) AS result
