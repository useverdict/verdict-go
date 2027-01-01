-- Parameters: ["00000000-0000-0000-0000-000000000004","00000000-0000-0000-0000-000000000098"]

SELECT value::text
FROM (
  SELECT allowed.value AS "value"
  FROM (
    SELECT DISTINCT is_active_row."user_id" AS value
    FROM "items" AS belongs_to_row
    CROSS JOIN "active_users" AS is_active_row
    WHERE belongs_to_row."id" = $1::uuid
    AND belongs_to_row."organization_id" = $2::uuid
    AND is_active_row."user_id" IS NOT NULL
    AND ((EXISTS (
          SELECT 1
          FROM "item_lineage" AS is_within_row
          WHERE is_within_row."ancestor_id" IS NOT NULL
          AND is_within_row."descendant_id" = $1::uuid
          AND ((EXISTS (
                SELECT 1
                FROM "item_shares" AS user_share_row
                WHERE user_share_row."user_id" = is_active_row."user_id"
                AND user_share_row."item_id" = is_within_row."ancestor_id"
                AND user_share_row."role" IN ('viewer', 'editor')
              )
              OR EXISTS (
                SELECT 1
                FROM "team_shares" AS shared_with_team_row
                JOIN "team_roles" AS has_team_role_row ON has_team_role_row."team_id" = shared_with_team_row."team_id"
                WHERE shared_with_team_row."item_id" = is_within_row."ancestor_id"
                AND has_team_role_row."user_id" = is_active_row."user_id"
                AND shared_with_team_row."role" IN ('viewer', 'editor')
                AND has_team_role_row."role" IN ('member', 'lead')
              )
              OR EXISTS (
                SELECT 1
                FROM "group_shares" AS shared_with_group_row
                CROSS JOIN "linked_profiles" AS linked_profile_row
                JOIN "group_profiles" AS group_profile_row ON group_profile_row."profile_id" = linked_profile_row."profile_id"
                AND group_profile_row."group_id" = shared_with_group_row."group_id"
                WHERE shared_with_group_row."item_id" = is_within_row."ancestor_id"
                AND linked_profile_row."user_id" = is_active_row."user_id"
                AND shared_with_group_row."role" IN ('viewer', 'editor')
              )
              OR EXISTS (
                SELECT 1
                FROM "team_root_folders" AS team_root_folder_row
                JOIN "team_roles" AS has_team_role_row_2 ON has_team_role_row_2."team_id" = team_root_folder_row."team_id"
                WHERE team_root_folder_row."item_id" = is_within_row."ancestor_id"
                AND has_team_role_row_2."user_id" = is_active_row."user_id"
                AND has_team_role_row_2."role" IN ('lead', 'owner')
                AND 'editor'::text IN ('viewer', 'editor')
              )
              OR EXISTS (
                SELECT 1
                FROM "personal_root_folders" AS personal_root_folder_row
                WHERE personal_root_folder_row."item_id" = is_within_row."ancestor_id"
                AND personal_root_folder_row."user_id" = is_active_row."user_id"
                AND 'editor'::text IN ('viewer', 'editor')
              )
              OR EXISTS (
                SELECT 1
                FROM "module_root_folders" AS module_root_folder_row
                CROSS JOIN "organization_roles" AS has_org_role_row
                WHERE module_root_folder_row."item_id" = is_within_row."ancestor_id"
                AND module_root_folder_row."module" = 'org_files'
                AND module_root_folder_row."organization_id" = $2::uuid
                AND has_org_role_row."user_id" = is_active_row."user_id"
                AND has_org_role_row."organization_id" = $2::uuid
                AND has_org_role_row."role" IN ('staff', 'admin')
                AND 'viewer'::text IN ('viewer', 'editor')
              )
              OR EXISTS (
                SELECT 1
                FROM "module_root_folders" AS module_root_folder_row_2
                CROSS JOIN "organization_roles" AS has_org_role_row_2
                WHERE module_root_folder_row_2."item_id" = is_within_row."ancestor_id"
                AND module_root_folder_row_2."module" = 'shared_templates'
                AND module_root_folder_row_2."organization_id" = $2::uuid
                AND has_org_role_row_2."user_id" = is_active_row."user_id"
                AND has_org_role_row_2."organization_id" = $2::uuid
                AND has_org_role_row_2."role" IN ('staff', 'admin')
                AND 'editor'::text IN ('viewer', 'editor')
              )))
        )
        OR EXISTS (
          SELECT 1
          FROM "items" AS is_folder_row
          WHERE is_folder_row."kind" = 'folder'
          AND is_folder_row."id" = $1::uuid
          AND ((EXISTS (
                SELECT 1
                FROM "team_root_folders" AS team_root_folder_row_2
                JOIN "team_roles" AS has_team_role_row_3 ON has_team_role_row_3."team_id" = team_root_folder_row_2."team_id"
                WHERE team_root_folder_row_2."item_id" = $1::uuid
                AND has_team_role_row_3."user_id" = is_active_row."user_id"
                AND has_team_role_row_3."role" IN ('member', 'lead')
              )
              OR EXISTS (
                SELECT 1
                FROM "archive_root_folders" AS archive_root_folder_row
                WHERE archive_root_folder_row."item_id" = $1::uuid
                AND archive_root_folder_row."user_id" = is_active_row."user_id"
              )
              OR EXISTS (
                SELECT 1
                FROM "module_root_folders" AS module_root_folder_row_3
                CROSS JOIN "organization_roles" AS has_org_role_row_3
                WHERE module_root_folder_row_3."item_id" = $1::uuid
                AND module_root_folder_row_3."organization_id" = $2::uuid
                AND has_org_role_row_3."user_id" = is_active_row."user_id"
                AND has_org_role_row_3."organization_id" = $2::uuid
                AND has_org_role_row_3."role" IN ('staff', 'admin')
                AND module_root_folder_row_3."module" IN ('projects', 'notes', 'archives')
              )
              OR EXISTS (
                SELECT 1
                FROM "module_root_folders" AS module_root_folder_row_4
                CROSS JOIN "organization_roles" AS has_org_role_row_4
                WHERE module_root_folder_row_4."item_id" = $1::uuid
                AND module_root_folder_row_4."module" = 'workspaces'
                AND module_root_folder_row_4."organization_id" = $2::uuid
                AND has_org_role_row_4."role" IS NOT NULL
                AND has_org_role_row_4."user_id" = is_active_row."user_id"
                AND has_org_role_row_4."organization_id" = $2::uuid
              )
              OR EXISTS (
                SELECT 1
                FROM "organization_system_folders" AS org_system_folder_row
                CROSS JOIN "organization_roles" AS has_org_role_row_5
                WHERE org_system_folder_row."item_id" = $1::uuid
                AND org_system_folder_row."organization_id" = $2::uuid
                AND has_org_role_row_5."user_id" = is_active_row."user_id"
                AND has_org_role_row_5."organization_id" = $2::uuid
                AND has_org_role_row_5."role" IN ('staff', 'admin')
              )))
        )))
    AND NOT EXISTS (
      SELECT 1
      FROM "suspended_users" AS is_suspended_row
      WHERE is_suspended_row."user_id" = is_active_row."user_id"
    )
  ) AS allowed
) AS allowed
