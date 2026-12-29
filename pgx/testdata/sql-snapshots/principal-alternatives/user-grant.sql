-- Parameters: ["reviewer","draft"]

SELECT (EXISTS (
    SELECT 1
    FROM "user_grants" AS user_grants_row
    WHERE user_grants_row."user_id" = $1::text
    AND user_grants_row."document_id" = $2::text
  )) AS result
