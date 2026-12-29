-- Parameters: ["alice"]

SELECT 'identity:Team'::text AS t0_tag, member_row.c1 AS t0_value
FROM (
  SELECT DISTINCT visible_memberships_row."team_id"::text COLLATE "C"
  FROM "visible_memberships" AS visible_memberships_row
  WHERE visible_memberships_row."user_id" = $1::text
  AND visible_memberships_row."team_id" IS NOT NULL
) AS member_row(c1)
