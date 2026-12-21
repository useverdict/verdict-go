-- Parameters: ["alice","draft",["alice"]]

SELECT EXISTS (
  SELECT 1
  FROM "document_owners" AS owner_row
  CROSS JOIN (
    SELECT incoming.v0 AS c0
    FROM unnest($3::text[]) AS incoming(v0)
  ) AS authenticated_row
  WHERE owner_row."document_id" = $2::text
  AND owner_row."owner_id" = $1::text
  AND authenticated_row.c0 = $1::text
) AS result
