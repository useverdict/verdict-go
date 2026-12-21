-- Parameters: ["reviewer","status"]

SELECT EXISTS (
  SELECT 1
  FROM "service_grants" AS s
  WHERE s."service_id" = $1::text
  AND s."document_id" = $2::text
) AS result
