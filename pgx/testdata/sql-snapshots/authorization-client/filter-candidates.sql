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
      WITH RECURSIVE verdict_walk(candidate, node) AS (
        SELECT w.node, w.node
        FROM (
          SELECT value::text COLLATE "C" AS node
          FROM filter_candidates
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
        SELECT $2::text, direct_grants_row."document_id"::text COLLATE "C"
        FROM "direct_grants" AS direct_grants_row
        WHERE direct_grants_row."user_id" = $2::text
        AND direct_grants_row."document_id" IS NOT NULL
        UNION ALL
        SELECT $2::text, shared_grants_row."document_id"::text COLLATE "C"
        FROM "shared_grants" AS shared_grants_row
        WHERE shared_grants_row."user_id" = $2::text
        AND shared_grants_row."document_id" IS NOT NULL
      ) AS b("user", "document") ON w.node = b."document"
    )
    SELECT DISTINCT allow_row."document" AS value
    FROM (
      SELECT readable_row."user", readable_row."document"
      FROM "readable" AS readable_row
    ) AS allow_row("user", "document")
    WHERE NOT EXISTS (
      SELECT 1
      FROM (
        SELECT blocks_row."document_id"::text COLLATE "C"
        FROM "blocks" AS blocks_row
        WHERE blocks_row."user_id" = $2::text
        AND EXISTS (
          SELECT 1
          FROM filter_candidates
          WHERE blocks_row."document_id" COLLATE "C" = filter_candidates.value
        )
      ) AS deny_row("document")
      WHERE $2::text = allow_row."user"
      AND deny_row."document" = allow_row."document"
    )
    AND allow_row."user" = $2::text
    AND EXISTS (
      SELECT 1
      FROM filter_candidates
      WHERE allow_row."document" = filter_candidates.value
    )
  ) AS allowed
) AS filtered
