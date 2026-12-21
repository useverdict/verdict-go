-- Parameters: ["alice"]

SELECT DISTINCT 'identity:Team'::text COLLATE "C" AS t0_tag, s."team_id"::text COLLATE "C" AS t0_value
FROM "visible_memberships" AS s
WHERE s."team_id" IS NOT NULL
AND s."user_id" = $1::text
