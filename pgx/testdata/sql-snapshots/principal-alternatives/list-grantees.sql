-- Parameters: ["draft"]

SELECT grantee_row.t0_tag AS t0_tag, grantee_row.c0 AS t0_value
FROM ((
    SELECT DISTINCT 'identity:User'::text, user_grants_row."user_id"::text COLLATE "C"
    FROM "user_grants" AS user_grants_row
    WHERE user_grants_row."user_id" IS NOT NULL
    AND user_grants_row."document_id" = $1::text
    UNION
    SELECT DISTINCT 'identity:ServiceAccount'::text, service_grants_row."service_id"::text COLLATE "C"
    FROM "service_grants" AS service_grants_row
    WHERE service_grants_row."service_id" IS NOT NULL
    AND service_grants_row."document_id" = $1::text
  )) AS grantee_row(t0_tag, c0)
