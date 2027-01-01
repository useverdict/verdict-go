-- Parameters: [1,"alice",1]

SELECT d.id
FROM documents d
WHERE d.rank >= $1
AND (
  SELECT (
    WITH RECURSIVE verdict_walk(candidate, node) AS (
      SELECT verdict_outer.value::text COLLATE "C", verdict_outer.value::text COLLATE "C"
      WHERE verdict_outer.value::text COLLATE "C" IS NOT NULL
      UNION
      SELECT verdict_walk_row.candidate, hop.node
      FROM verdict_walk AS verdict_walk_row
      CROSS JOIN LATERAL (
        SELECT parents_row."parent"::text COLLATE "C" AS node
        FROM "parents" AS parents_row
        WHERE parents_row."child" COLLATE "C" = verdict_walk_row.node
        AND parents_row."parent" IS NOT NULL
        OFFSET 0
      ) AS hop
    )
    SELECT (verdict_outer.value IS NOT NULL
      AND NOT EXISTS (
        SELECT 1
        WHERE 'alice'::text = $2::text
        AND 'blocked' = verdict_outer.value
      )
      AND EXISTS (
        SELECT 1
        FROM verdict_walk AS verdict_walk_row
        JOIN "grants" AS grants_row ON grants_row."resource" COLLATE "C" = verdict_walk_row.node
        WHERE grants_row."actor" = $2::text
      ))
  )
  FROM (
    SELECT "d"."id" AS value
  ) AS verdict_outer
) ORDER BY d.rank DESC
LIMIT $3
