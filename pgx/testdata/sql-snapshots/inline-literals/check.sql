-- Parameters: ["one","a"]

SELECT (EXISTS (
    SELECT 1
    FROM (
      SELECT team_row."org"::text COLLATE "C"
      FROM "memberships" AS member_row
      JOIN "teams" AS team_row ON team_row."team" COLLATE "C" = member_row."team"
      WHERE member_row."actor" = $1::text
      AND member_row."role" IN ('editor', 'admin')
      AND team_row."org" IS NOT NULL
    ) AS has_role_row("org")
    JOIN "documents" AS document_row ON document_row."org" COLLATE "C" = has_role_row."org"
    WHERE document_row."id" = $2::text
  )) AS result
