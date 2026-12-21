-- Parameters: [1,"alice",3]

SELECT d.id
FROM documents d
JOIN (
  SELECT allowed.value AS "document_id"
  FROM (
    WITH RECURSIVE "readable"("u", "d") AS (
      (
        SELECT base.*
        FROM (
          SELECT $2::text, grants_row."resource"::text COLLATE "C"
          FROM "grants" AS grants_row
          WHERE grants_row."actor" = $2::text
          AND grants_row."resource" IS NOT NULL
        ) AS base("u", "d")
        WHERE base."u" = $2::text
      )
      UNION
      SELECT step.*
      FROM "readable" AS recursive_row
      CROSS JOIN LATERAL (
        SELECT recursive_row."u", parent_row."child"::text COLLATE "C"
        FROM "parents" AS parent_row
        WHERE recursive_row."d" COLLATE "C" = parent_row."parent"
        AND parent_row."child" IS NOT NULL
      ) AS step
    )
    SELECT DISTINCT allow_row."d" AS value
    FROM (
      SELECT readable_row."u", readable_row."d"
      FROM "readable" AS readable_row
    ) AS allow_row("u", "d")
    WHERE NOT EXISTS (
      SELECT 1
      FROM (
        SELECT 'alice'::text, 'blocked'::text
      ) AS deny_row(c0, c2)
      WHERE deny_row.c0 = allow_row."u"
      AND deny_row.c2 = allow_row."d"
    )
    AND allow_row."u" = $2::text
  ) AS allowed
) allowed ON allowed.document_id = d.id
WHERE d.rank >= $1 ORDER BY d.rank DESC
LIMIT $3
