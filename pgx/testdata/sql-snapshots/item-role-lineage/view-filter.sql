-- Parameters: [["00000000-0000-0000-0000-000000000001","00000000-0000-0000-0000-000000000002","00000000-0000-0000-0000-000000000003","00000000-0000-0000-0000-000000000004","00000000-0000-0000-0000-000000000005","00000000-0000-0000-0000-000000000006","00000000-0000-0000-0000-000000000007"],"00000000-0000-0000-0000-000000000091","00000000-0000-0000-0000-000000000098"]

SELECT value::text
FROM (
  SELECT allowed.value AS "value"
  FROM (
    WITH filter_candidates(native) AS (
      SELECT id
      FROM unnest($1::uuid[]) AS candidate(id)
    )
    SELECT DISTINCT belongs_to_row."id" AS value
    FROM "active_users" AS is_active_row
    CROSS JOIN "items" AS belongs_to_row
    WHERE is_active_row."user_id" = $2::uuid
    AND belongs_to_row."id" IS NOT NULL
    AND belongs_to_row."organization_id" = $3::uuid
    AND ((EXISTS (
          SELECT 1
          FROM "item_lineage" AS is_within_row
          WHERE is_within_row."ancestor_id" IS NOT NULL
          AND is_within_row."descendant_id" = belongs_to_row."id"
          AND ((EXISTS (
                SELECT 1
                FROM "item_shares" AS user_share_row
                WHERE user_share_row."user_id" = $2::uuid
                AND user_share_row."item_id" = is_within_row."ancestor_id"
                AND user_share_row."role" IN ('viewer', 'editor')
              )
              OR EXISTS (
                SELECT 1
                FROM "team_shares" AS shared_with_team_row
                JOIN "team_roles" AS has_team_role_row ON has_team_role_row."team_id" = shared_with_team_row."team_id"
                WHERE shared_with_team_row."item_id" = is_within_row."ancestor_id"
                AND has_team_role_row."user_id" = $2::uuid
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
                AND linked_profile_row."user_id" = $2::uuid
                AND shared_with_group_row."role" IN ('viewer', 'editor')
              )
              OR EXISTS (
                SELECT 1
                FROM "team_root_folders" AS team_root_folder_row
                JOIN "team_roles" AS has_team_role_row_2 ON has_team_role_row_2."team_id" = team_root_folder_row."team_id"
                WHERE team_root_folder_row."item_id" = is_within_row."ancestor_id"
                AND has_team_role_row_2."user_id" = $2::uuid
                AND has_team_role_row_2."role" IN ('lead', 'owner')
                AND 'editor'::text IN ('viewer', 'editor')
              )
              OR EXISTS (
                SELECT 1
                FROM "personal_root_folders" AS personal_root_folder_row
                WHERE personal_root_folder_row."item_id" = is_within_row."ancestor_id"
                AND personal_root_folder_row."user_id" = $2::uuid
                AND 'editor'::text IN ('viewer', 'editor')
              ))
            OR (EXISTS (
                SELECT 1
                FROM "organization_roles" AS has_org_role_row
                WHERE has_org_role_row."user_id" = $2::uuid
                AND has_org_role_row."organization_id" = $3::uuid
                AND has_org_role_row."role" IN ('staff', 'admin')
              )
              AND (EXISTS (
                  SELECT 1
                  FROM "module_root_folders" AS module_root_folder_row
                  WHERE module_root_folder_row."item_id" = is_within_row."ancestor_id"
                  AND module_root_folder_row."module" = 'org_files'
                  AND module_root_folder_row."organization_id" = $3::uuid
                  AND 'viewer'::text IN ('viewer', 'editor')
                )
                OR EXISTS (
                  SELECT 1
                  FROM "module_root_folders" AS module_root_folder_row_2
                  WHERE module_root_folder_row_2."item_id" = is_within_row."ancestor_id"
                  AND module_root_folder_row_2."module" = 'shared_templates'
                  AND module_root_folder_row_2."organization_id" = $3::uuid
                  AND 'editor'::text IN ('viewer', 'editor')
                ))))
        )
        OR EXISTS (
          SELECT 1
          FROM "items" AS is_folder_row
          WHERE is_folder_row."kind" = 'folder'
          AND is_folder_row."id" = belongs_to_row."id"
          AND ((EXISTS (
                SELECT 1
                FROM "team_root_folders" AS team_root_folder_row_2
                JOIN "team_roles" AS has_team_role_row_3 ON has_team_role_row_3."team_id" = team_root_folder_row_2."team_id"
                WHERE team_root_folder_row_2."item_id" = belongs_to_row."id"
                AND has_team_role_row_3."user_id" = $2::uuid
                AND has_team_role_row_3."role" IN ('member', 'lead')
              )
              OR EXISTS (
                SELECT 1
                FROM "archive_root_folders" AS archive_root_folder_row
                WHERE archive_root_folder_row."item_id" = belongs_to_row."id"
                AND archive_root_folder_row."user_id" = $2::uuid
              ))
            OR (EXISTS (
                SELECT 1
                FROM "organization_roles" AS has_org_role_row
                WHERE has_org_role_row."user_id" = $2::uuid
                AND has_org_role_row."organization_id" = $3::uuid
                AND has_org_role_row."role" IN ('staff', 'admin')
              )
              AND (EXISTS (
                  SELECT 1
                  FROM "module_root_folders" AS module_root_folder_row_3
                  WHERE module_root_folder_row_3."item_id" = belongs_to_row."id"
                  AND module_root_folder_row_3."organization_id" = $3::uuid
                  AND module_root_folder_row_3."module" IN ('projects', 'notes', 'archives')
                )
                OR EXISTS (
                  SELECT 1
                  FROM "organization_system_folders" AS org_system_folder_row
                  WHERE org_system_folder_row."item_id" = belongs_to_row."id"
                  AND org_system_folder_row."organization_id" = $3::uuid
                )))
            OR (EXISTS (
                SELECT 1
                FROM "organization_roles" AS has_org_role_row_2
                WHERE has_org_role_row_2."role" IS NOT NULL
                AND has_org_role_row_2."user_id" = $2::uuid
                AND has_org_role_row_2."organization_id" = $3::uuid
              )
              AND (EXISTS (
                  SELECT 1
                  FROM "module_root_folders" AS module_root_folder_row_4
                  WHERE module_root_folder_row_4."item_id" = belongs_to_row."id"
                  AND module_root_folder_row_4."module" = 'workspaces'
                  AND module_root_folder_row_4."organization_id" = $3::uuid
                ))))
        )))
    AND NOT EXISTS (
      SELECT 1
      FROM "suspended_users" AS is_suspended_row
      WHERE is_suspended_row."user_id" = $2::uuid
    )
    AND EXISTS (
      SELECT 1
      FROM filter_candidates
      WHERE belongs_to_row."id" = filter_candidates.native
    )
  ) AS allowed
) AS filtered
