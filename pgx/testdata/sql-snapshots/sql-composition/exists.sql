-- Parameters: [1,"alice",1]

SELECT d.id
FROM documents d
WHERE d.rank >= $1
AND EXISTS (
  WITH RECURSIVE verdict_outer(value) AS (
    SELECT "d"."id"
  ),
  "readable"("u", "d") AS (
    WITH RECURSIVE verdict_walk(candidate, node) AS (
      SELECT w.node, w.node
      FROM (
        SELECT verdict_outer.value::text COLLATE "C" AS node
        FROM verdict_outer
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
    SELECT DISTINCT b."u", w.candidate
    FROM verdict_walk AS w
    JOIN (
      SELECT $2::text, grants_row."resource"::text COLLATE "C"
      FROM "grants" AS grants_row
      WHERE grants_row."actor" = $2::text
      AND grants_row."resource" IS NOT NULL
    ) AS b("u", "d") ON w.node = b."d"
  )
  SELECT 1
  FROM (
    SELECT readable_row."u", readable_row."d"
    FROM "readable" AS readable_row
  ) AS allow_row("u", "d")
  CROSS JOIN verdict_outer
  WHERE NOT EXISTS (
    SELECT 1
    FROM (
      SELECT 'alice'::text, 'blocked'::text
    ) AS deny_row(c0, c2)
    WHERE deny_row.c0 = allow_row."u"
    AND deny_row.c2 = allow_row."d"
  )
  AND allow_row."u" = $2::text
  AND verdict_outer.value IS NOT NULL
  AND allow_row."d" COLLATE "C" = verdict_outer.value
) ORDER BY d.rank DESC
LIMIT $3
