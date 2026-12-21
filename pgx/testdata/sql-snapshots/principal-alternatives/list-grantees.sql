-- Parameters: ["draft"]

SELECT DISTINCT 'identity:User'::text COLLATE "C" AS t0_tag, s."user_id"::text COLLATE "C" AS t0_value
FROM "user_grants" AS s
WHERE s."user_id" IS NOT NULL
AND s."document_id" = $1::text
UNION
SELECT DISTINCT 'identity:ServiceAccount'::text COLLATE "C" AS t0_tag, s."service_id"::text COLLATE "C" AS t0_value
FROM "service_grants" AS s
WHERE s."service_id" IS NOT NULL
AND s."document_id" = $1::text
