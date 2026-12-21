-- Parameters: [["00000000-0000-0000-0000-000000000001","00000000-0000-0000-0000-000000000002","00000000-0000-0000-0000-000000000003","00000000-0000-0000-0000-000000000004","00000000-0000-0000-0000-000000000005","00000000-0000-0000-0000-000000000006","00000000-0000-0000-0000-000000000007"],"00000000-0000-0000-0000-000000000098","00000000-0000-0000-0000-000000000091"]

SELECT value::text
FROM (
  SELECT allowed.value AS "value"
  FROM (
    WITH filter_candidates(native) AS (
      SELECT id
      FROM unnest($1::uuid[]) AS candidate(id)
    )
    SELECT DISTINCT belongs_to_row."id" AS value
    FROM "items" AS belongs_to_row
    JOIN (
      SELECT is_within_row."descendant_id"
      FROM "item_lineage" AS is_within_row
      JOIN (
        SELECT item_shares_row."item_id"
        FROM "item_shares" AS item_shares_row
        WHERE item_shares_row."user_id" = $3::uuid
        AND item_shares_row."role" = 'editor'
        AND item_shares_row."item_id" IS NOT NULL
        UNION ALL
        SELECT shared_with_team_row."item_id"
        FROM "team_shares" AS shared_with_team_row
        JOIN "team_roles" AS has_team_role_row ON has_team_role_row."team_id" = shared_with_team_row."team_id"
        WHERE shared_with_team_row."item_id" IS NOT NULL
        AND shared_with_team_row."role" = 'editor'
        AND has_team_role_row."user_id" = $3::uuid
        AND has_team_role_row."role" IN ('member', 'lead')
        UNION ALL
        SELECT shared_with_group_row."item_id"
        FROM "group_shares" AS shared_with_group_row
        JOIN "group_profiles" AS group_profile_row ON group_profile_row."group_id" = shared_with_group_row."group_id"
        JOIN "linked_profiles" AS linked_profile_row ON linked_profile_row."profile_id" = group_profile_row."profile_id"
        WHERE shared_with_group_row."item_id" IS NOT NULL
        AND shared_with_group_row."role" = 'editor'
        AND linked_profile_row."user_id" = $3::uuid
        UNION ALL
        SELECT team_root_folder_row."item_id"
        FROM "team_root_folders" AS team_root_folder_row
        JOIN "team_roles" AS has_team_role_row_2 ON has_team_role_row_2."team_id" = team_root_folder_row."team_id"
        WHERE team_root_folder_row."item_id" IS NOT NULL
        AND has_team_role_row_2."user_id" = $3::uuid
        AND has_team_role_row_2."role" IN ('lead', 'owner')
        UNION ALL
        SELECT personal_root_folders_row."item_id"
        FROM "personal_root_folders" AS personal_root_folders_row
        WHERE personal_root_folders_row."item_id" IS NOT NULL
        AND personal_root_folders_row."user_id" = $3::uuid
        UNION ALL
        SELECT module_root_folder_row."item_id"
        FROM "module_root_folders" AS module_root_folder_row
        CROSS JOIN (
          SELECT 1
          FROM "organization_roles" AS organization_roles_row
          WHERE organization_roles_row."user_id" = $3::uuid
          AND organization_roles_row."role" IN ('staff', 'admin')
          AND organization_roles_row."organization_id" = $2::uuid
        ) AS is_staff_row(unit)
        WHERE module_root_folder_row."item_id" IS NOT NULL
        AND module_root_folder_row."module" = 'shared_templates'
        AND module_root_folder_row."organization_id" = $2::uuid
      ) AS has_role_row(c2) ON has_role_row.c2 = is_within_row."ancestor_id"
      WHERE EXISTS (
        SELECT 1
        FROM filter_candidates
        WHERE is_within_row."descendant_id" = filter_candidates.native
      )
    ) AS has_permission_row("item") ON has_permission_row."item" = belongs_to_row."id"
    WHERE EXISTS (
      SELECT 1
      FROM "active_users" AS active_users_row
      WHERE active_users_row."user_id" = $3::uuid
    )
    AND NOT EXISTS (
      SELECT 1
      FROM "suspended_users" AS suspended_users_row
      WHERE suspended_users_row."user_id" = $3::uuid
    )
    AND EXISTS (
      SELECT 1
      FROM filter_candidates
      WHERE belongs_to_row."id" = filter_candidates.native
    )
    AND belongs_to_row."organization_id" = $2::uuid
  ) AS allowed
) AS filtered
