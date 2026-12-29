-- Parameters: ["draft","alice",["alice"]]

SELECT (EXISTS (
    SELECT 1
    FROM "document_owners" AS owner_row
    CROSS JOIN unnest($3::text[]) AS authenticated_row(v0)
    WHERE owner_row."document_id" = $1::text
    AND owner_row."owner_id" = $2::text
    AND authenticated_row.v0 = $2::text
  )) AS result
