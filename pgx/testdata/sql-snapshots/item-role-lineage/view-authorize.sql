-- Parameters: ["00000000-0000-0000-0000-000000000004","00000000-0000-0000-0000-000000000098","00000000-0000-0000-0000-000000000091"]

SELECT (EXISTS (
    SELECT 1
    FROM "active_users" AS active_users_row
    WHERE active_users_row."user_id" = $3::uuid
  )
  AND NOT EXISTS (
    SELECT 1
    FROM "suspended_users" AS suspended_users_row
    WHERE suspended_users_row."user_id" = $3::uuid
  )
  AND (EXISTS (
      SELECT 1
      FROM "items" AS belongs_to_row
      CROSS JOIN (
        SELECT 1
        FROM "item_lineage" AS is_within_row
        JOIN (
          SELECT item_shares_row."item_id"
          FROM "item_shares" AS item_shares_row
          WHERE item_shares_row."user_id" = $3::uuid
          AND item_shares_row."role" IN ('viewer', 'editor')
          AND item_shares_row."item_id" IS NOT NULL
        ) AS has_role_row(c2) ON has_role_row.c2 = is_within_row."ancestor_id"
        WHERE is_within_row."descendant_id" = $1::uuid
      ) AS has_permission_row(unit)
      WHERE belongs_to_row."id" = $1::uuid
      AND belongs_to_row."organization_id" = $2::uuid
    )
    OR EXISTS (
      SELECT 1
      FROM "items" AS belongs_to_row_2
      CROSS JOIN (
        SELECT 1
        FROM "item_lineage" AS is_within_row_2
        JOIN (
          SELECT shared_with_team_row."item_id"
          FROM "team_shares" AS shared_with_team_row
          JOIN "team_roles" AS has_team_role_row_2 ON has_team_role_row_2."team_id" = shared_with_team_row."team_id"
          WHERE shared_with_team_row."item_id" IS NOT NULL
          AND shared_with_team_row."role" IN ('viewer', 'editor')
          AND has_team_role_row_2."user_id" = $3::uuid
          AND has_team_role_row_2."role" IN ('member', 'lead')
        ) AS has_role_row_2(c2) ON has_role_row_2.c2 = is_within_row_2."ancestor_id"
        WHERE is_within_row_2."descendant_id" = $1::uuid
      ) AS has_permission_row_2(unit)
      WHERE belongs_to_row_2."id" = $1::uuid
      AND belongs_to_row_2."organization_id" = $2::uuid
    )
    OR EXISTS (
      SELECT 1
      FROM "items" AS belongs_to_row_3
      CROSS JOIN (
        SELECT 1
        FROM "item_lineage" AS is_within_row_3
        JOIN (
          SELECT shared_with_group_row."item_id"
          FROM "group_shares" AS shared_with_group_row
          JOIN "group_profiles" AS group_profile_row ON group_profile_row."group_id" = shared_with_group_row."group_id"
          JOIN "linked_profiles" AS linked_profile_row ON linked_profile_row."profile_id" = group_profile_row."profile_id"
          WHERE shared_with_group_row."item_id" IS NOT NULL
          AND shared_with_group_row."role" IN ('viewer', 'editor')
          AND linked_profile_row."user_id" = $3::uuid
        ) AS has_role_row_3(c2) ON has_role_row_3.c2 = is_within_row_3."ancestor_id"
        WHERE is_within_row_3."descendant_id" = $1::uuid
      ) AS has_permission_row_3(unit)
      WHERE belongs_to_row_3."id" = $1::uuid
      AND belongs_to_row_3."organization_id" = $2::uuid
    )
    OR EXISTS (
      SELECT 1
      FROM "items" AS belongs_to_row_4
      CROSS JOIN (
        SELECT 1
        FROM "item_lineage" AS is_within_row_4
        JOIN (
          SELECT team_root_folder_row_2."item_id"
          FROM "team_root_folders" AS team_root_folder_row_2
          JOIN "team_roles" AS has_team_role_row_3 ON has_team_role_row_3."team_id" = team_root_folder_row_2."team_id"
          WHERE team_root_folder_row_2."item_id" IS NOT NULL
          AND has_team_role_row_3."user_id" = $3::uuid
          AND has_team_role_row_3."role" IN ('lead', 'owner')
        ) AS has_role_row_4(c2) ON has_role_row_4.c2 = is_within_row_4."ancestor_id"
        WHERE is_within_row_4."descendant_id" = $1::uuid
      ) AS has_permission_row_4(unit)
      WHERE belongs_to_row_4."id" = $1::uuid
      AND belongs_to_row_4."organization_id" = $2::uuid
    )
    OR EXISTS (
      SELECT 1
      FROM "items" AS belongs_to_row_5
      CROSS JOIN (
        SELECT 1
        FROM "item_lineage" AS is_within_row_5
        JOIN (
          SELECT personal_root_folders_row."item_id"
          FROM "personal_root_folders" AS personal_root_folders_row
          WHERE personal_root_folders_row."item_id" IS NOT NULL
          AND personal_root_folders_row."user_id" = $3::uuid
        ) AS has_role_row_5(c2) ON has_role_row_5.c2 = is_within_row_5."ancestor_id"
        WHERE is_within_row_5."descendant_id" = $1::uuid
      ) AS has_permission_row_5(unit)
      WHERE belongs_to_row_5."id" = $1::uuid
      AND belongs_to_row_5."organization_id" = $2::uuid
    )
    OR EXISTS (
      SELECT 1
      FROM "items" AS belongs_to_row_6
      CROSS JOIN (
        SELECT 1
        FROM "item_lineage" AS is_within_row_6
        JOIN (
          SELECT module_root_folder_row_3."item_id"
          FROM "module_root_folders" AS module_root_folder_row_3
          CROSS JOIN (
            SELECT 1
            FROM "organization_roles" AS organization_roles_row
            WHERE organization_roles_row."user_id" = $3::uuid
            AND organization_roles_row."role" IN ('staff', 'admin')
            AND organization_roles_row."organization_id" = $2::uuid
          ) AS is_staff_row_3(unit)
          WHERE module_root_folder_row_3."item_id" IS NOT NULL
          AND module_root_folder_row_3."module" = 'org_files'
          AND module_root_folder_row_3."organization_id" = $2::uuid
        ) AS has_role_row_6(c2) ON has_role_row_6.c2 = is_within_row_6."ancestor_id"
        WHERE is_within_row_6."descendant_id" = $1::uuid
      ) AS has_permission_row_6(unit)
      WHERE belongs_to_row_6."id" = $1::uuid
      AND belongs_to_row_6."organization_id" = $2::uuid
    )
    OR EXISTS (
      SELECT 1
      FROM "items" AS belongs_to_row_7
      CROSS JOIN (
        SELECT 1
        FROM "item_lineage" AS is_within_row_7
        JOIN (
          SELECT module_root_folder_row_4."item_id"
          FROM "module_root_folders" AS module_root_folder_row_4
          CROSS JOIN (
            SELECT 1
            FROM "organization_roles" AS organization_roles_row
            WHERE organization_roles_row."user_id" = $3::uuid
            AND organization_roles_row."role" IN ('staff', 'admin')
            AND organization_roles_row."organization_id" = $2::uuid
          ) AS is_staff_row_4(unit)
          WHERE module_root_folder_row_4."item_id" IS NOT NULL
          AND module_root_folder_row_4."module" = 'shared_templates'
          AND module_root_folder_row_4."organization_id" = $2::uuid
        ) AS has_role_row_7(c2) ON has_role_row_7.c2 = is_within_row_7."ancestor_id"
        WHERE is_within_row_7."descendant_id" = $1::uuid
      ) AS has_permission_row_7(unit)
      WHERE belongs_to_row_7."id" = $1::uuid
      AND belongs_to_row_7."organization_id" = $2::uuid
    )
    OR EXISTS (
      SELECT 1
      FROM "items" AS belongs_to_row_8
      CROSS JOIN (
        SELECT 1
        FROM "items" AS is_folder_row
        CROSS JOIN (
          SELECT 1
          FROM "team_root_folders" AS team_root_folder_row
          JOIN "team_roles" AS has_team_role_row ON has_team_role_row."team_id" = team_root_folder_row."team_id"
          WHERE team_root_folder_row."item_id" = $1::uuid
          AND has_team_role_row."user_id" = $3::uuid
          AND has_team_role_row."role" IN ('member', 'lead')
        ) AS has_role_row_8(unit)
        WHERE is_folder_row."id" = $1::uuid
        AND is_folder_row."kind" = 'folder'
      ) AS has_permission_row_8(unit)
      WHERE belongs_to_row_8."id" = $1::uuid
      AND belongs_to_row_8."organization_id" = $2::uuid
    )
    OR EXISTS (
      SELECT 1
      FROM "items" AS belongs_to_row_9
      CROSS JOIN (
        SELECT 1
        FROM "items" AS is_folder_row_2
        CROSS JOIN (
          SELECT 1
          FROM "archive_root_folders" AS archive_root_folders_row
          WHERE archive_root_folders_row."item_id" = $1::uuid
          AND archive_root_folders_row."user_id" = $3::uuid
        ) AS has_role_row_9(unit)
        WHERE is_folder_row_2."id" = $1::uuid
        AND is_folder_row_2."kind" = 'folder'
      ) AS has_permission_row_9(unit)
      WHERE belongs_to_row_9."id" = $1::uuid
      AND belongs_to_row_9."organization_id" = $2::uuid
    )
    OR EXISTS (
      SELECT 1
      FROM "items" AS belongs_to_row_10
      CROSS JOIN (
        SELECT 1
        FROM "items" AS is_folder_row_3
        CROSS JOIN (
          SELECT 1
          FROM "module_root_folders" AS module_root_folder_row
          CROSS JOIN (
            SELECT 1
            FROM "organization_roles" AS organization_roles_row
            WHERE organization_roles_row."user_id" = $3::uuid
            AND organization_roles_row."role" IN ('staff', 'admin')
            AND organization_roles_row."organization_id" = $2::uuid
          ) AS is_staff_row(unit)
          WHERE module_root_folder_row."item_id" = $1::uuid
          AND module_root_folder_row."module" IN ('projects', 'notes', 'archives')
          AND module_root_folder_row."organization_id" = $2::uuid
        ) AS has_role_row_10(unit)
        WHERE is_folder_row_3."id" = $1::uuid
        AND is_folder_row_3."kind" = 'folder'
      ) AS has_permission_row_10(unit)
      WHERE belongs_to_row_10."id" = $1::uuid
      AND belongs_to_row_10."organization_id" = $2::uuid
    )
    OR EXISTS (
      SELECT 1
      FROM "items" AS belongs_to_row_11
      CROSS JOIN (
        SELECT 1
        FROM "items" AS is_folder_row_4
        CROSS JOIN (
          SELECT 1
          FROM "module_root_folders" AS module_root_folder_row_2
          CROSS JOIN (
            SELECT 1
            FROM "organization_roles" AS organization_roles_row_2
            WHERE organization_roles_row_2."user_id" = $3::uuid
            AND organization_roles_row_2."role" IS NOT NULL
            AND organization_roles_row_2."organization_id" = $2::uuid
          ) AS is_org_member_row(unit)
          WHERE module_root_folder_row_2."item_id" = $1::uuid
          AND module_root_folder_row_2."module" = 'workspaces'
          AND module_root_folder_row_2."organization_id" = $2::uuid
        ) AS has_role_row_11(unit)
        WHERE is_folder_row_4."id" = $1::uuid
        AND is_folder_row_4."kind" = 'folder'
      ) AS has_permission_row_11(unit)
      WHERE belongs_to_row_11."id" = $1::uuid
      AND belongs_to_row_11."organization_id" = $2::uuid
    )
    OR EXISTS (
      SELECT 1
      FROM "items" AS belongs_to_row_12
      CROSS JOIN (
        SELECT 1
        FROM "items" AS is_folder_row_5
        CROSS JOIN (
          SELECT 1
          FROM "organization_system_folders" AS org_system_folder_row
          CROSS JOIN (
            SELECT 1
            FROM "organization_roles" AS organization_roles_row
            WHERE organization_roles_row."user_id" = $3::uuid
            AND organization_roles_row."role" IN ('staff', 'admin')
            AND organization_roles_row."organization_id" = $2::uuid
          ) AS is_staff_row_2(unit)
          WHERE org_system_folder_row."item_id" = $1::uuid
          AND org_system_folder_row."organization_id" = $2::uuid
        ) AS has_role_row_12(unit)
        WHERE is_folder_row_5."id" = $1::uuid
        AND is_folder_row_5."kind" = 'folder'
      ) AS has_permission_row_12(unit)
      WHERE belongs_to_row_12."id" = $1::uuid
      AND belongs_to_row_12."organization_id" = $2::uuid
    ))) AS result
