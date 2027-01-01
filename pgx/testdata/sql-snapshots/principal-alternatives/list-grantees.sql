-- Parameters: ["draft"]

SELECT 'identity:User'::text AS t0_tag, grantee_row.c0 AS t0_value
FROM (
  SELECT DISTINCT grantee_row."user_id" COLLATE "C", grantee_row."document_id" COLLATE "C"
  FROM "user_grants" AS grantee_row
  WHERE grantee_row."user_id" IS NOT NULL
  AND grantee_row."document_id" = $1::text
) AS grantee_row(c0, c1)
UNION ALL
SELECT 'identity:ServiceAccount'::text AS t0_tag, grantee_row_2.c0 AS t0_value
FROM (
  SELECT DISTINCT grantee_row_2."service_id" COLLATE "C", grantee_row_2."document_id" COLLATE "C"
  FROM "service_grants" AS grantee_row_2
  WHERE grantee_row_2."service_id" IS NOT NULL
  AND grantee_row_2."document_id" = $1::text
) AS grantee_row_2(c0, c1)
