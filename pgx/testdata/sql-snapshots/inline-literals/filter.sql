-- Parameters: [["a","b","c","missing"],"one"]

SELECT value::text
FROM (
  SELECT allowed.value AS "value"
  FROM (
    WITH filter_candidates(value) AS (
      SELECT value
      FROM unnest($1::text[]) AS candidate(value)
    )
    SELECT DISTINCT document_row."id"::text COLLATE "C" AS value
    FROM (
      SELECT team_row."org"::text COLLATE "C"
      FROM "memberships" AS member_row
      JOIN "teams" AS team_row ON team_row."team" COLLATE "C" = member_row."team"
      WHERE member_row."actor" = $2::text
      AND member_row."role" IN ('editor', 'admin')
      AND team_row."org" IS NOT NULL
    ) AS has_role_row("org")
    JOIN "documents" AS document_row ON document_row."org" COLLATE "C" = has_role_row."org"
    WHERE EXISTS (
      SELECT 1
      FROM filter_candidates
      WHERE document_row."id" COLLATE "C" = filter_candidates.value
    )
    AND EXISTS (
      SELECT 1
      FROM filter_candidates
      WHERE document_row."id"::text COLLATE "C" = filter_candidates.value
    )
  ) AS allowed
) AS filtered
