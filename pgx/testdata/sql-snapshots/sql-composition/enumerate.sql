-- Parameters: [1,"alice",3]

SELECT d.id
FROM documents d
JOIN (
  SELECT allowed.value AS "document_id"
  FROM (
    WITH RECURSIVE "readable"("u", "d") AS (
      SELECT $2::text COLLATE "C", grant_row."resource"::text COLLATE "C"
      FROM "grants" AS grant_row
      WHERE grant_row."resource" IS NOT NULL
      AND grant_row."actor" = $2::text
      UNION
      SELECT $2::text COLLATE "C", parent_row."child"::text COLLATE "C"
      FROM readable AS recursive_row
      JOIN "parents" AS parent_row ON parent_row."parent" COLLATE "C" = recursive_row."d"
      WHERE recursive_row."u" = $2::text
      AND parent_row."child" IS NOT NULL
    )
    SELECT DISTINCT permitted.value AS value
    FROM (
      SELECT readable_row."d" AS value
      FROM readable AS readable_row
      WHERE readable_row."u" = $2::text
    ) AS permitted
    WHERE NOT EXISTS (
      SELECT 1
      FROM (
        SELECT 'blocked'::text AS value
        WHERE 'alice'::text = $2::text
      ) AS blocked
      WHERE blocked.value = permitted.value
    )
  ) AS allowed
) allowed ON allowed.document_id = d.id
WHERE d.rank >= $1 ORDER BY d.rank DESC
LIMIT $3
