-- Parameters: [["00000000-0000-0000-0000-000000000001","00000000-0000-0000-0000-000000000002","00000000-0000-0000-0000-000000000003","00000000-0000-0000-0000-000000000004","00000000-0000-0000-0000-000000000005","00000000-0000-0000-0000-000000000006","00000000-0000-0000-0000-000000000007"],"00000000-0000-0000-0000-000000000098","00000000-0000-0000-0000-000000000091"]

SELECT value::text
FROM (
  SELECT allowed.value AS "value"
  FROM (
    WITH filter_candidates(native) AS (
      SELECT id
      FROM unnest($1::uuid[]) AS candidate(id)
    ),
    "has_team_role"(c2) AS (
      SELECT team_roles_row_2."team_id"
      FROM "team_roles" AS team_roles_row_2
      WHERE team_roles_row_2."user_id" = $3::uuid
      AND team_roles_row_2."role" IN ('member', 'lead')
      AND team_roles_row_2."team_id" IS NOT NULL
    ),
    "is_staff"(unit) AS (
      SELECT 1
      FROM "organization_roles" AS organization_roles_row
      WHERE organization_roles_row."user_id" = $3::uuid
      AND organization_roles_row."role" IN ('staff', 'admin')
      AND organization_roles_row."organization_id" = $2::uuid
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
        AND item_shares_row."role" IN ('viewer', 'editor')
        AND item_shares_row."item_id" IS NOT NULL
        UNION ALL
        SELECT shared_with_team_row."item_id"
        FROM "team_shares" AS shared_with_team_row
        JOIN "has_team_role" AS has_team_role_row_2 ON has_team_role_row_2.c2 = shared_with_team_row."team_id"
        WHERE shared_with_team_row."item_id" IS NOT NULL
        AND shared_with_team_row."role" IN ('viewer', 'editor')
        UNION ALL
        SELECT shared_with_group_row."item_id"
        FROM "group_shares" AS shared_with_group_row
        JOIN "group_profiles" AS group_profile_row ON group_profile_row."group_id" = shared_with_group_row."group_id"
        JOIN "linked_profiles" AS linked_profile_row ON linked_profile_row."profile_id" = group_profile_row."profile_id"
        WHERE shared_with_group_row."item_id" IS NOT NULL
        AND shared_with_group_row."role" IN ('viewer', 'editor')
        AND linked_profile_row."user_id" = $3::uuid
        UNION ALL
        SELECT team_root_folder_row_2."item_id"
        FROM "team_root_folders" AS team_root_folder_row_2
        JOIN "team_roles" AS has_team_role_row_3 ON has_team_role_row_3."team_id" = team_root_folder_row_2."team_id"
        WHERE team_root_folder_row_2."item_id" IS NOT NULL
        AND has_team_role_row_3."user_id" = $3::uuid
        AND has_team_role_row_3."role" IN ('lead', 'owner')
        UNION ALL
        SELECT personal_root_folders_row."item_id"
        FROM "personal_root_folders" AS personal_root_folders_row
        WHERE personal_root_folders_row."item_id" IS NOT NULL
        AND personal_root_folders_row."user_id" = $3::uuid
        UNION ALL
        SELECT module_root_folder_row_3."item_id"
        FROM "module_root_folders" AS module_root_folder_row_3
        CROSS JOIN "is_staff" AS is_staff_row_3
        WHERE module_root_folder_row_3."item_id" IS NOT NULL
        AND module_root_folder_row_3."module" = 'org_files'
        AND module_root_folder_row_3."organization_id" = $2::uuid
        UNION ALL
        SELECT module_root_folder_row_4."item_id"
        FROM "module_root_folders" AS module_root_folder_row_4
        CROSS JOIN "is_staff" AS is_staff_row_4
        WHERE module_root_folder_row_4."item_id" IS NOT NULL
        AND module_root_folder_row_4."module" = 'shared_templates'
        AND module_root_folder_row_4."organization_id" = $2::uuid
      ) AS has_role_row(c2) ON has_role_row.c2 = is_within_row."ancestor_id"
      WHERE EXISTS (
        SELECT 1
        FROM filter_candidates
        WHERE is_within_row."descendant_id" = filter_candidates.native
      )
      UNION ALL
      SELECT is_folder_row."id"
      FROM "items" AS is_folder_row
      JOIN (
        SELECT team_root_folder_row."item_id"
        FROM "team_root_folders" AS team_root_folder_row
        JOIN "has_team_role" AS has_team_role_row ON has_team_role_row.c2 = team_root_folder_row."team_id"
        WHERE EXISTS (
          SELECT 1
          FROM filter_candidates
          WHERE team_root_folder_row."item_id" = filter_candidates.native
        )
        UNION ALL
        SELECT archive_root_folders_row."item_id"
        FROM "archive_root_folders" AS archive_root_folders_row
        WHERE EXISTS (
          SELECT 1
          FROM filter_candidates
          WHERE archive_root_folders_row."item_id" = filter_candidates.native
        )
        AND archive_root_folders_row."user_id" = $3::uuid
        UNION ALL
        SELECT module_root_folder_row."item_id"
        FROM "module_root_folders" AS module_root_folder_row
        CROSS JOIN "is_staff" AS is_staff_row
        WHERE EXISTS (
          SELECT 1
          FROM filter_candidates
          WHERE module_root_folder_row."item_id" = filter_candidates.native
        )
        AND module_root_folder_row."module" IN ('projects', 'notes', 'archives')
        AND module_root_folder_row."organization_id" = $2::uuid
        UNION ALL
        SELECT module_root_folder_row_2."item_id"
        FROM "module_root_folders" AS module_root_folder_row_2
        CROSS JOIN (
          SELECT 1
          FROM "organization_roles" AS organization_roles_row_2
          WHERE organization_roles_row_2."user_id" = $3::uuid
          AND organization_roles_row_2."role" IS NOT NULL
          AND organization_roles_row_2."organization_id" = $2::uuid
        ) AS is_org_member_row(unit)
        WHERE EXISTS (
          SELECT 1
          FROM filter_candidates
          WHERE module_root_folder_row_2."item_id" = filter_candidates.native
        )
        AND module_root_folder_row_2."module" = 'workspaces'
        AND module_root_folder_row_2."organization_id" = $2::uuid
        UNION ALL
        SELECT org_system_folder_row."item_id"
        FROM "organization_system_folders" AS org_system_folder_row
        CROSS JOIN "is_staff" AS is_staff_row_2
        WHERE EXISTS (
          SELECT 1
          FROM filter_candidates
          WHERE org_system_folder_row."item_id" = filter_candidates.native
        )
        AND org_system_folder_row."organization_id" = $2::uuid
      ) AS has_role_row_2("folder") ON has_role_row_2."folder" = is_folder_row."id"
      WHERE EXISTS (
        SELECT 1
        FROM filter_candidates
        WHERE is_folder_row."id" = filter_candidates.native
      )
      AND is_folder_row."kind" = 'folder'
    ) AS has_permission_row(c2) ON has_permission_row.c2 = belongs_to_row."id"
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
