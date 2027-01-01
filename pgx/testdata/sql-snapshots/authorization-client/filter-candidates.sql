-- Parameters: [["leaf","blocked","root","leaf","missing"],"alice"]

SELECT value::text
FROM (
  SELECT allowed.value AS "value"
  FROM (
    WITH RECURSIVE filter_candidates(value) AS (
      SELECT value
      FROM unnest($1::text[]) AS candidate(value)
    ),
    "readable"("user", "document") AS (
      SELECT $2::text COLLATE "C", direct_grant_row."document_id"::text COLLATE "C"
      FROM "direct_grants" AS direct_grant_row
      WHERE direct_grant_row."document_id" IS NOT NULL
      AND direct_grant_row."user_id" = $2::text
      UNION
      SELECT $2::text COLLATE "C", shared_grant_row."document_id"::text COLLATE "C"
      FROM "shared_grants" AS shared_grant_row
      WHERE shared_grant_row."document_id" IS NOT NULL
      AND shared_grant_row."user_id" = $2::text
      UNION
      SELECT $2::text COLLATE "C", parent_row."child"::text COLLATE "C"
      FROM readable AS recursive_row
      JOIN "parents" AS parent_row ON parent_row."parent" COLLATE "C" = recursive_row."document"
      WHERE recursive_row."user" = $2::text
      AND parent_row."child" IS NOT NULL
    )
    SELECT DISTINCT permitted.value AS value
    FROM (
      SELECT readable_row."document" AS value
      FROM readable AS readable_row
      WHERE readable_row."user" = $2::text
    ) AS permitted
    WHERE NOT EXISTS (
      SELECT 1
      FROM (
        SELECT blocked_row."document_id" AS value
        FROM "blocks" AS blocked_row
        WHERE blocked_row."document_id" IS NOT NULL
        AND blocked_row."user_id" = $2::text
      ) AS blocked
      WHERE blocked.value = permitted.value
    )
    AND EXISTS (
      SELECT 1
      FROM filter_candidates
      WHERE permitted.value = filter_candidates.value
    )
  ) AS allowed
) AS filtered
