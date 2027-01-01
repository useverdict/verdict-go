-- Parameters: [["a","b","c","missing"],"one"]

SELECT value::text
FROM (
  SELECT allowed.value AS "value"
  FROM (
    WITH filter_candidates(value) AS (
      SELECT value
      FROM unnest($1::text[]) AS candidate(value)
    )
    SELECT DISTINCT document_row."id" AS value
    FROM "memberships" AS member_row
    JOIN "teams" AS team_row ON team_row."team" COLLATE "C" = member_row."team"
    JOIN "documents" AS document_row ON document_row."org" COLLATE "C" = team_row."org"
    WHERE member_row."actor" = $2::text
    AND document_row."id" IS NOT NULL
    AND member_row."role" IN ('editor', 'admin')
    AND EXISTS (
      SELECT 1
      FROM filter_candidates
      WHERE document_row."id" COLLATE "C" = filter_candidates.value
    )
  ) AS allowed
) AS filtered
