-- Parameters: ["orphan","alice"]

WITH RECURSIVE verdict_walk(candidate, node) AS (
  SELECT $1::text COLLATE "C", $1::text COLLATE "C"
  WHERE $1::text COLLATE "C" IS NOT NULL
  UNION
  SELECT verdict_walk_row.candidate, parent_row."parent"::text COLLATE "C"
  FROM verdict_walk AS verdict_walk_row
  JOIN "parents" AS parent_row ON parent_row."child" COLLATE "C" = verdict_walk_row.node
  WHERE parent_row."parent" IS NOT NULL
)
SELECT EXISTS (
  SELECT 1
  FROM verdict_walk AS verdict_walk_row
  JOIN "grants" AS grant_row ON grant_row."folder" COLLATE "C" = verdict_walk_row.node
  WHERE grant_row."actor" = $2::text
) AS result
