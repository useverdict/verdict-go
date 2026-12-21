-- Parameters: ["alice","infra"]

SELECT EXISTS (
  SELECT 1
  FROM "visible_memberships" AS s
  WHERE s."user_id" = $1::text
  AND s."team_id" = $2::text
) AS result
