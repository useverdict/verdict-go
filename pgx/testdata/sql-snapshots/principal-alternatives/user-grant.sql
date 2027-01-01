-- Parameters: ["reviewer","draft"]

SELECT EXISTS (
  SELECT 1
  FROM "user_grants" AS grantee_row
  WHERE grantee_row."user_id" = $1::text
  AND grantee_row."document_id" = $2::text
) AS result
