-- Parameters: ["alice","leaf","read"]

WITH RECURSIVE verdict_proof_nodes(node) AS (
  SELECT $2::text COLLATE "C"
  WHERE $3::text COLLATE "C" = 'read'::text
  UNION
  SELECT s."parent"::text COLLATE "C"
  FROM verdict_proof_nodes AS w
  JOIN "parents" AS s ON s."child" COLLATE "C" = w.node
  WHERE s."parent" COLLATE "C" IS NOT NULL
), verdict_proof_grants(node, route) AS (
  SELECT s."document_id"::text COLLATE "C", 'direct_grant'::text
  FROM "direct_grants" AS s
  WHERE s."user_id" COLLATE "C" = $1::text
  AND s."document_id" COLLATE "C" IN (
    SELECT node
    FROM verdict_proof_nodes
  )
  UNION ALL
  SELECT s."document_id"::text COLLATE "C", 'shared_grant'::text
  FROM "shared_grants" AS s
  WHERE s."user_id" COLLATE "C" = $1::text
  AND s."document_id" COLLATE "C" IN (
    SELECT node
    FROM verdict_proof_nodes
  )
), verdict_proof_admitted AS (
  SELECT 1
  FROM verdict_proof_grants
  LIMIT 1
), verdict_proof_distances(node, depth) AS (
  SELECT node, 0
  FROM verdict_proof_grants
  UNION
  SELECT s."child"::text COLLATE "C", d.depth + 1
  FROM verdict_proof_distances AS d
  JOIN "parents" AS s ON s."parent" COLLATE "C" = d.node
  WHERE d.depth < (
    SELECT count(*) - 1
    FROM verdict_proof_nodes
  )
  AND s."child" COLLATE "C" IN (
    SELECT node
    FROM verdict_proof_nodes
  )
), verdict_proof_ranks(node, depth) AS (
  SELECT node, min(depth)
  FROM verdict_proof_distances GROUP BY node
), verdict_proof_path(node, path, depth) AS (
  SELECT r.node, ARRAY[r.node], r.depth
  FROM verdict_proof_ranks AS r
  WHERE r.node = $2::text
  UNION ALL
  SELECT next.node, p.path || next.node, next.depth
  FROM verdict_proof_path AS p
  CROSS JOIN LATERAL (
    SELECT r.node, r.depth
    FROM "parents" AS s
    JOIN verdict_proof_ranks AS r ON s."parent" COLLATE "C" = r.node
    WHERE s."child" COLLATE "C" = p.node
    AND r.depth = p.depth - 1 ORDER BY r.node
    LIMIT 1
  ) AS next
)
SELECT COALESCE((
    SELECT jsonb_build_array(g.route, p.path)::text
    FROM verdict_proof_path AS p
    JOIN verdict_proof_grants AS g ON p.node = g.node
    WHERE p.depth = 0 ORDER BY g.route COLLATE "C"
    LIMIT 1
  ), '') AS proof_steps
FROM verdict_proof_admitted
