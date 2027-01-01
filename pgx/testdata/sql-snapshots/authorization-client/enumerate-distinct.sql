-- Parameters: ["alice"]

WITH RECURSIVE "readable"("user", "document") AS (
  SELECT $1::text COLLATE "C", direct_grant_row."document_id"::text COLLATE "C"
  FROM "direct_grants" AS direct_grant_row
  WHERE direct_grant_row."document_id" IS NOT NULL
  AND direct_grant_row."user_id" = $1::text
  UNION
  SELECT $1::text COLLATE "C", shared_grant_row."document_id"::text COLLATE "C"
  FROM "shared_grants" AS shared_grant_row
  WHERE shared_grant_row."document_id" IS NOT NULL
  AND shared_grant_row."user_id" = $1::text
  UNION
  SELECT $1::text COLLATE "C", parent_row."child"::text COLLATE "C"
  FROM readable AS recursive_row
  JOIN "parents" AS parent_row ON parent_row."parent" COLLATE "C" = recursive_row."document"
  WHERE recursive_row."user" = $1::text
  AND parent_row."child" IS NOT NULL
)
SELECT 'identity:Document'::text AS t0_tag, readable_row."document" AS t0_value
FROM readable AS readable_row
WHERE readable_row."user" = $1::text
AND NOT EXISTS (
  SELECT 1
  FROM (
    SELECT DISTINCT blocked_row."user_id" COLLATE "C", blocked_row."document_id" COLLATE "C"
    FROM "blocks" AS blocked_row
    WHERE blocked_row."document_id" IS NOT NULL
    AND blocked_row."user_id" = $1::text
  ) AS blocked_row(c0, c1)
  WHERE blocked_row.c1 COLLATE "C" = readable_row."document"
)
