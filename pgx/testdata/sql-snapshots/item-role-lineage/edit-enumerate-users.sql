-- Parameters: ["00000000-0000-0000-0000-000000000004","00000000-0000-0000-0000-000000000098"]

SELECT value::text
FROM (
  SELECT allowed.value AS "value"
  FROM (
    SELECT user_share_row."user_id" AS value
    FROM "items" AS belongs_to_row
    CROSS JOIN "item_lineage" AS is_within_row
    JOIN "item_shares" AS user_share_row ON user_share_row."item_id" = is_within_row."ancestor_id"
    JOIN "active_users" AS is_active_row ON is_active_row."user_id" = user_share_row."user_id"
    WHERE belongs_to_row."id" = $1::uuid
    AND belongs_to_row."organization_id" = $2::uuid
    AND is_within_row."descendant_id" = $1::uuid
    AND user_share_row."role" = 'editor'
    AND NOT EXISTS (
      SELECT 1
      FROM "suspended_users" AS is_suspended_row
      WHERE is_suspended_row."user_id" = user_share_row."user_id"
    )
    UNION
    SELECT has_team_role_row."user_id" AS value
    FROM "items" AS belongs_to_row
    CROSS JOIN "item_lineage" AS is_within_row
    JOIN "team_shares" AS shared_with_team_row ON shared_with_team_row."item_id" = is_within_row."ancestor_id"
    JOIN "team_roles" AS has_team_role_row ON has_team_role_row."team_id" = shared_with_team_row."team_id"
    JOIN "active_users" AS is_active_row_2 ON is_active_row_2."user_id" = has_team_role_row."user_id"
    WHERE belongs_to_row."id" = $1::uuid
    AND belongs_to_row."organization_id" = $2::uuid
    AND is_within_row."descendant_id" = $1::uuid
    AND shared_with_team_row."role" = 'editor'
    AND has_team_role_row."role" IN ('member', 'lead')
    AND NOT EXISTS (
      SELECT 1
      FROM "suspended_users" AS is_suspended_row_2
      WHERE is_suspended_row_2."user_id" = has_team_role_row."user_id"
    )
    UNION
    SELECT linked_profile_row."user_id" AS value
    FROM "items" AS belongs_to_row
    CROSS JOIN "item_lineage" AS is_within_row
    JOIN "group_shares" AS shared_with_group_row ON shared_with_group_row."item_id" = is_within_row."ancestor_id"
    JOIN "group_profiles" AS group_profile_row ON group_profile_row."group_id" = shared_with_group_row."group_id"
    JOIN "linked_profiles" AS linked_profile_row ON linked_profile_row."profile_id" = group_profile_row."profile_id"
    JOIN "active_users" AS is_active_row_3 ON is_active_row_3."user_id" = linked_profile_row."user_id"
    WHERE belongs_to_row."id" = $1::uuid
    AND belongs_to_row."organization_id" = $2::uuid
    AND is_within_row."descendant_id" = $1::uuid
    AND shared_with_group_row."role" = 'editor'
    AND NOT EXISTS (
      SELECT 1
      FROM "suspended_users" AS is_suspended_row_3
      WHERE is_suspended_row_3."user_id" = linked_profile_row."user_id"
    )
    UNION
    SELECT has_team_role_row_2."user_id" AS value
    FROM "items" AS belongs_to_row
    CROSS JOIN "item_lineage" AS is_within_row
    JOIN "team_root_folders" AS team_root_folder_row ON team_root_folder_row."item_id" = is_within_row."ancestor_id"
    JOIN "team_roles" AS has_team_role_row_2 ON has_team_role_row_2."team_id" = team_root_folder_row."team_id"
    JOIN "active_users" AS is_active_row_4 ON is_active_row_4."user_id" = has_team_role_row_2."user_id"
    WHERE belongs_to_row."id" = $1::uuid
    AND belongs_to_row."organization_id" = $2::uuid
    AND is_within_row."descendant_id" = $1::uuid
    AND has_team_role_row_2."role" IN ('lead', 'owner')
    AND NOT EXISTS (
      SELECT 1
      FROM "suspended_users" AS is_suspended_row_4
      WHERE is_suspended_row_4."user_id" = has_team_role_row_2."user_id"
    )
    UNION
    SELECT personal_root_folder_row."user_id" AS value
    FROM "items" AS belongs_to_row
    CROSS JOIN "item_lineage" AS is_within_row
    JOIN "personal_root_folders" AS personal_root_folder_row ON personal_root_folder_row."item_id" = is_within_row."ancestor_id"
    JOIN "active_users" AS is_active_row_5 ON is_active_row_5."user_id" = personal_root_folder_row."user_id"
    WHERE belongs_to_row."id" = $1::uuid
    AND belongs_to_row."organization_id" = $2::uuid
    AND is_within_row."descendant_id" = $1::uuid
    AND NOT EXISTS (
      SELECT 1
      FROM "suspended_users" AS is_suspended_row_5
      WHERE is_suspended_row_5."user_id" = personal_root_folder_row."user_id"
    )
    UNION
    SELECT has_org_role_row."user_id" AS value
    FROM "items" AS belongs_to_row
    CROSS JOIN "item_lineage" AS is_within_row
    JOIN "module_root_folders" AS module_root_folder_row ON module_root_folder_row."item_id" = is_within_row."ancestor_id"
    CROSS JOIN "organization_roles" AS has_org_role_row
    JOIN "active_users" AS is_active_row_6 ON is_active_row_6."user_id" = has_org_role_row."user_id"
    WHERE belongs_to_row."id" = $1::uuid
    AND belongs_to_row."organization_id" = $2::uuid
    AND is_within_row."descendant_id" = $1::uuid
    AND module_root_folder_row."module" = 'shared_templates'
    AND module_root_folder_row."organization_id" = $2::uuid
    AND has_org_role_row."organization_id" = $2::uuid
    AND has_org_role_row."role" IN ('staff', 'admin')
    AND NOT EXISTS (
      SELECT 1
      FROM "suspended_users" AS is_suspended_row_6
      WHERE is_suspended_row_6."user_id" = has_org_role_row."user_id"
    )
  ) AS allowed
) AS allowed
