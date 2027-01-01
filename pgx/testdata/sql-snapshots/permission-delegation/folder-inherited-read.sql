-- Parameters: ["grandchild","bob"]

WITH RECURSIVE verdict_walk(candidate, node) AS (
  SELECT $1::text COLLATE "C", $1::text COLLATE "C"
  WHERE $1::text COLLATE "C" IS NOT NULL
  UNION
  SELECT verdict_walk_row.candidate, parent_row."parent"::text COLLATE "C"
  FROM verdict_walk AS verdict_walk_row
  JOIN "folder_parents" AS parent_row ON parent_row."child" COLLATE "C" = verdict_walk_row.node
  WHERE parent_row."parent" IS NOT NULL
)
SELECT EXISTS (
  SELECT 1
  FROM verdict_walk AS verdict_walk_row
  JOIN "folder_grants" AS folder_grant_row ON folder_grant_row."folder" COLLATE "C" = verdict_walk_row.node
  WHERE folder_grant_row."actor" = $2::text
) AS result
