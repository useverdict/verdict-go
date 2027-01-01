-- Parameters: ["alice"]

SELECT 'identity:Team'::text AS t0_tag, member_row.c1 AS t0_value
FROM (
  SELECT DISTINCT member_row."user_id" COLLATE "C", member_row."team_id" COLLATE "C"
  FROM "visible_memberships" AS member_row
  WHERE member_row."team_id" IS NOT NULL
  AND member_row."user_id" = $1::text
) AS member_row(c0, c1)
