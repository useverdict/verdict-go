-- Parameters: ["alice","blocked"]

WITH RECURSIVE "readable"("user", "document") AS (
  WITH RECURSIVE verdict_walk(candidate, node) AS (
    SELECT w.node, w.node
    FROM (
      SELECT $2::text COLLATE "C" AS node
    ) AS w
    WHERE w.node IS NOT NULL
    UNION
    SELECT w.candidate, hop.node
    FROM verdict_walk AS w
    CROSS JOIN LATERAL (
      SELECT e.c1 AS node
      FROM (
        SELECT parents_row."child"::text COLLATE "C", parents_row."parent"::text COLLATE "C"
        FROM "parents" AS parents_row
        WHERE parents_row."child" IS NOT NULL
        AND parents_row."parent" IS NOT NULL
      ) AS e(c0, c1)
      WHERE e.c0 = w.node
      OFFSET 0
    ) AS hop
  )
  SELECT DISTINCT b."user", w.candidate
  FROM verdict_walk AS w
  JOIN (
    SELECT $1::text, direct_grants_row."document_id"::text COLLATE "C"
    FROM "direct_grants" AS direct_grants_row
    WHERE direct_grants_row."user_id" = $1::text
    AND direct_grants_row."document_id" IS NOT NULL
    UNION ALL
    SELECT $1::text, shared_grants_row."document_id"::text COLLATE "C"
    FROM "shared_grants" AS shared_grants_row
    WHERE shared_grants_row."user_id" = $1::text
    AND shared_grants_row."document_id" IS NOT NULL
  ) AS b("user", "document") ON w.node = b."document"
)
SELECT EXISTS (
  SELECT 1
  FROM (
    SELECT readable_row."user", readable_row."document"
    FROM "readable" AS readable_row
  ) AS allow_row("user", "document")
  WHERE NOT EXISTS (
    SELECT 1
    FROM (
      SELECT 1
      FROM "blocks" AS blocks_row
      WHERE blocks_row."user_id" = $1::text
      AND blocks_row."document_id" = $2::text
    ) AS deny_row(unit)
    WHERE $1::text = allow_row."user"
    AND $2::text = allow_row."document"
  )
  AND allow_row."user" = $1::text
  AND allow_row."document" = $2::text
) AS result
