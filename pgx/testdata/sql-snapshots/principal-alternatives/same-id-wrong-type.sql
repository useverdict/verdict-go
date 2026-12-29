-- Parameters: ["reviewer","draft"]

SELECT (EXISTS (
    SELECT 1
    FROM "service_grants" AS service_grants_row
    WHERE service_grants_row."service_id" = $1::text
    AND service_grants_row."document_id" = $2::text
  )) AS result
