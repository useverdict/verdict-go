-- Parameters: ["alice","infra"]

SELECT (EXISTS (
    SELECT 1
    FROM "visible_memberships" AS visible_memberships_row
    WHERE visible_memberships_row."user_id" = $1::text
    AND visible_memberships_row."team_id" = $2::text
  )) AS result
