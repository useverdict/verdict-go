-- Parameters: ["alice"]

WITH RECURSIVE "readable"("user", "document") AS (
  (
    SELECT base.*
    FROM (
      SELECT $1::text, direct_grant_row.c1
      FROM (
        SELECT DISTINCT direct_grants_row."document_id"::text COLLATE "C"
        FROM "direct_grants" AS direct_grants_row
        WHERE direct_grants_row."user_id" = $1::text
        AND direct_grants_row."document_id" IS NOT NULL
      ) AS direct_grant_row(c1)
      UNION ALL
      SELECT $1::text, shared_grant_row.c1
      FROM (
        SELECT DISTINCT shared_grants_row."document_id"::text COLLATE "C"
        FROM "shared_grants" AS shared_grants_row
        WHERE shared_grants_row."user_id" = $1::text
        AND shared_grants_row."document_id" IS NOT NULL
      ) AS shared_grant_row(c1)
    ) AS base("user", "document")
    WHERE base."user" = $1::text
  )
  UNION
  SELECT step.*
  FROM "readable" AS recursive_row
  CROSS JOIN LATERAL (
    SELECT recursive_row."user", parent_row.c0
    FROM (
      SELECT DISTINCT parents_row."child"::text COLLATE "C", parents_row."parent"::text COLLATE "C"
      FROM "parents" AS parents_row
      WHERE parents_row."child" IS NOT NULL
      AND parents_row."parent" IS NOT NULL
    ) AS parent_row(c0, c1)
    WHERE recursive_row."document" = parent_row.c1
  ) AS step
)
SELECT 'identity:Document'::text AS t0_tag, allow_row."document" AS t0_value
FROM (
  SELECT readable_row."user", readable_row."document"
  FROM "readable" AS readable_row
) AS allow_row("user", "document")
WHERE NOT EXISTS (
  SELECT 1
  FROM (
    SELECT blocks_row."document_id"::text COLLATE "C"
    FROM "blocks" AS blocks_row
    WHERE blocks_row."user_id" = $1::text
    AND blocks_row."document_id" IS NOT NULL
  ) AS deny_row("document")
  WHERE $1::text = allow_row."user"
  AND deny_row."document" = allow_row."document"
)
AND allow_row."user" = $1::text
