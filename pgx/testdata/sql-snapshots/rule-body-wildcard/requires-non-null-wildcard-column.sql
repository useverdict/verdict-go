-- Parameters: []

SELECT 'identity:Secret'::text AS t0_tag, secret_row.c0 AS t0_value
FROM (
  SELECT DISTINCT secrets_row."id"::text COLLATE "C", secrets_row."env_id"::text COLLATE "C"
  FROM "secrets" AS secrets_row
  WHERE secrets_row."id" IS NOT NULL
  AND secrets_row."env_id" IS NOT NULL
  AND secrets_row."archived" = ('false'::text)::boolean
) AS secret_row(c0, c1)
