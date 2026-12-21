-- Parameters: ["alice","orphan"]

WITH RECURSIVE "has_access"("user", "folder") AS (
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
    SELECT $1::text, grants_row."folder"::text COLLATE "C"
    FROM "grants" AS grants_row
    WHERE grants_row."actor" = $1::text
    AND grants_row."folder" IS NOT NULL
  ) AS b("user", "folder") ON w.node = b."folder"
)
SELECT EXISTS (
  SELECT 1
  FROM "has_access" AS has_access_row
  WHERE has_access_row."user" = $1::text
  AND has_access_row."folder" = $2::text
) AS result
