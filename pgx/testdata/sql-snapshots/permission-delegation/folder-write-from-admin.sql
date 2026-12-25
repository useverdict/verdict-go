-- Parameters: ["alice","team"]

SELECT (EXISTS (
    SELECT 1
    FROM "folder_admins" AS folder_admins_row
    WHERE folder_admins_row."actor" = $1::text
    AND folder_admins_row."folder" = $2::text
  )) AS result
