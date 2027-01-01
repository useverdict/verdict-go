-- Parameters: ["alice","infra"]

SELECT EXISTS (
  SELECT 1
  FROM "visible_memberships" AS member_row
  WHERE member_row."user_id" = $1::text
  AND member_row."team_id" = $2::text
) AS result
