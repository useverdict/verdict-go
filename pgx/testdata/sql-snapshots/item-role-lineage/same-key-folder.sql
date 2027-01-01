-- Parameters: ["00000000-0000-0000-0000-000000000001"]

SELECT EXISTS (
  SELECT 1
  FROM "items" AS is_folder_row
  CROSS JOIN "items" AS item_record_row
  WHERE is_folder_row."kind" = 'folder'
  AND is_folder_row."id" = $1::uuid
  AND item_record_row."id" = $1::uuid
) AS result
