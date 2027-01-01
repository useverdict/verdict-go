-- Parameters: ["alice","team"]

SELECT EXISTS (
  SELECT 1
  FROM "folder_admins" AS folder_admin_row
  WHERE folder_admin_row."actor" = $1::text
  AND folder_admin_row."folder" = $2::text
) AS result
