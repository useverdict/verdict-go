-- Parameters: []

SELECT 'identity:Secret'::text AS t0_tag, secret_row.c0 AS t0_value
FROM (
  SELECT DISTINCT secret_row."id" COLLATE "C", secret_row."env_id" COLLATE "C", secret_row."archived"
  FROM "secrets" AS secret_row
  WHERE secret_row."id" IS NOT NULL
  AND secret_row."env_id" IS NOT NULL
  AND secret_row."archived" = ('false'::text)::boolean
) AS secret_row(c0, c1, c2)
