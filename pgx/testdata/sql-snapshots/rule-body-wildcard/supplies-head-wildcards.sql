-- Parameters: ["assigned"]

SELECT EXISTS (
  SELECT 1
  FROM "secrets" AS secret_row
  WHERE secret_row."env_id" IS NOT NULL
  AND secret_row."id" = $1::text
  AND secret_row."archived" = ('false'::text)::boolean
) AS result
