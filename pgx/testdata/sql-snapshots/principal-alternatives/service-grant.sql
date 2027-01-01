-- Parameters: ["reviewer","status"]

SELECT EXISTS (
  SELECT 1
  FROM "service_grants" AS grantee_row
  WHERE grantee_row."service_id" = $1::text
  AND grantee_row."document_id" = $2::text
) AS result
