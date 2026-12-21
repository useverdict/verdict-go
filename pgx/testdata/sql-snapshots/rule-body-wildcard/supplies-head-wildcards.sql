-- Parameters: ["edit","other","assigned"]

WITH "secret"(t0_tag, t0_value, t1_tag, t1_value, t2_tag, t2_value) AS (
  SELECT 'identity:Secret'::text, "id"::text COLLATE "C", 'identity:Environment'::text, "env_id"::text COLLATE "C", 'boolean'::text, CASE WHEN "archived" THEN 'true'::text ELSE 'false'::text END
  FROM "secrets"
  WHERE "id" IS NOT NULL
  AND "env_id" IS NOT NULL
  AND "archived" IS NOT NULL
),
"blocked"(t0_tag, t0_value, t1_tag, t1_value, t2_tag, t2_value) AS (
  SELECT secret_row.t0_tag, secret_row.t0_value, 'string'::text, $1::text, 'identity:Environment'::text, $2::text
  FROM "secret" AS secret_row
  WHERE secret_row.t1_tag = 'identity:Environment'::text
  AND (secret_row.t2_tag = 'boolean'::text
    AND secret_row.t2_value = 'false'::text)
)
SELECT EXISTS (
  SELECT 1
  FROM "blocked" AS root
  WHERE (root.t0_tag = 'identity:Secret'::text
    AND root.t0_value = $3::text)
  AND (root.t1_tag = 'string'::text
    AND root.t1_value = $1::text)
  AND (root.t2_tag = 'identity:Environment'::text
    AND root.t2_value = $2::text)
) AS result
