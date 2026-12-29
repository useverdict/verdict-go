-- Parameters: ["00000000-0000-0000-0000-000000000006"]

SELECT (EXISTS (
    SELECT 1
    FROM "item_shares" AS has_viewer_row
    CROSS JOIN "item_shares" AS has_editor_row
    WHERE has_viewer_row."item_id" = $1::uuid
    AND has_viewer_row."role" = 'viewer'
    AND has_editor_row."item_id" = $1::uuid
    AND has_editor_row."role" = 'editor'
  )) AS result
