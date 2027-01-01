-- Parameters: ["blocked","alice"]

WITH RECURSIVE verdict_walk(candidate, node) AS (
  SELECT $1::text COLLATE "C", $1::text COLLATE "C"
  WHERE $1::text COLLATE "C" IS NOT NULL
  UNION
  SELECT verdict_walk_row.candidate, parent_row."parent"::text COLLATE "C"
  FROM verdict_walk AS verdict_walk_row
  JOIN "parents" AS parent_row ON parent_row."child" COLLATE "C" = verdict_walk_row.node
  WHERE parent_row."parent" IS NOT NULL
)
SELECT (NOT EXISTS (
    SELECT 1
    FROM "blocks" AS blocked_row
    WHERE blocked_row."user_id" = $2::text
    AND blocked_row."document_id" = $1::text
  )
  AND EXISTS (
    SELECT 1
    WHERE ((EXISTS (
          SELECT 1
          FROM verdict_walk AS verdict_walk_row
          JOIN "direct_grants" AS direct_grant_row ON direct_grant_row."document_id" COLLATE "C" = verdict_walk_row.node
          WHERE direct_grant_row."user_id" = $2::text
        )
        OR EXISTS (
          SELECT 1
          FROM verdict_walk AS verdict_walk_row
          JOIN "shared_grants" AS shared_grant_row ON shared_grant_row."document_id" COLLATE "C" = verdict_walk_row.node
          WHERE shared_grant_row."user_id" = $2::text
        )))
  )) AS result
