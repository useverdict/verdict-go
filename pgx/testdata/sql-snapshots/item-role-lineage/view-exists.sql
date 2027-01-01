-- Parameters: ["00000000-0000-0000-0000-000000000091","00000000-0000-0000-0000-000000000098"]

SELECT i.id::text
FROM items i
WHERE (NOT EXISTS (
    SELECT 1
    FROM "suspended_users" AS suspended_users_row
    WHERE suspended_users_row."user_id" = $1::uuid
  )
  AND "i"."id" IN (
    SELECT DISTINCT items_row."id"
    FROM "active_users" AS active_users_row
    CROSS JOIN "items" AS items_row
    WHERE active_users_row."user_id" = $1::uuid
    AND items_row."id" IS NOT NULL
    AND items_row."organization_id" = $2::uuid
    AND ((EXISTS (
          SELECT 1
          FROM "item_lineage" AS item_lineage_row
          WHERE item_lineage_row."ancestor_id" IS NOT NULL
          AND item_lineage_row."descendant_id" = items_row."id"
          AND ((EXISTS (
                SELECT 1
                FROM "item_shares" AS item_shares_row
                WHERE item_shares_row."user_id" = $1::uuid
                AND item_shares_row."item_id" = item_lineage_row."ancestor_id"
                AND item_shares_row."role" IN ('viewer', 'editor')
              )
              OR EXISTS (
                SELECT 1
                FROM "team_shares" AS team_shares_row
                JOIN "team_roles" AS team_roles_row ON team_roles_row."team_id" = team_shares_row."team_id"
                WHERE team_shares_row."item_id" = item_lineage_row."ancestor_id"
                AND team_roles_row."user_id" = $1::uuid
                AND team_shares_row."role" IN ('viewer', 'editor')
                AND team_roles_row."role" IN ('member', 'lead')
              )
              OR EXISTS (
                SELECT 1
                FROM "group_shares" AS group_shares_row
                CROSS JOIN "linked_profiles" AS linked_profiles_row
                JOIN "group_profiles" AS group_profiles_row ON group_profiles_row."profile_id" = linked_profiles_row."profile_id"
                AND group_profiles_row."group_id" = group_shares_row."group_id"
                WHERE group_shares_row."item_id" = item_lineage_row."ancestor_id"
                AND linked_profiles_row."user_id" = $1::uuid
                AND group_shares_row."role" IN ('viewer', 'editor')
              )
              OR EXISTS (
                SELECT 1
                FROM "team_root_folders" AS team_root_folders_row
                JOIN "team_roles" AS team_roles_row_2 ON team_roles_row_2."team_id" = team_root_folders_row."team_id"
                WHERE team_root_folders_row."item_id" = item_lineage_row."ancestor_id"
                AND team_roles_row_2."user_id" = $1::uuid
                AND team_roles_row_2."role" IN ('lead', 'owner')
                AND 'editor'::text IN ('viewer', 'editor')
              )
              OR EXISTS (
                SELECT 1
                FROM "personal_root_folders" AS personal_root_folders_row
                WHERE personal_root_folders_row."item_id" = item_lineage_row."ancestor_id"
                AND personal_root_folders_row."user_id" = $1::uuid
                AND 'editor'::text IN ('viewer', 'editor')
              ))
            OR (EXISTS (
                SELECT 1
                FROM "organization_roles" AS organization_roles_row
                WHERE organization_roles_row."user_id" = $1::uuid
                AND organization_roles_row."organization_id" = $2::uuid
                AND organization_roles_row."role" IN ('staff', 'admin')
              )
              AND (EXISTS (
                  SELECT 1
                  FROM "module_root_folders" AS module_root_folders_row
                  WHERE module_root_folders_row."item_id" = item_lineage_row."ancestor_id"
                  AND module_root_folders_row."module" = 'org_files'
                  AND module_root_folders_row."organization_id" = $2::uuid
                  AND 'viewer'::text IN ('viewer', 'editor')
                )
                OR EXISTS (
                  SELECT 1
                  FROM "module_root_folders" AS module_root_folders_row_2
                  WHERE module_root_folders_row_2."item_id" = item_lineage_row."ancestor_id"
                  AND module_root_folders_row_2."module" = 'shared_templates'
                  AND module_root_folders_row_2."organization_id" = $2::uuid
                  AND 'editor'::text IN ('viewer', 'editor')
                ))))
        )
        OR EXISTS (
          SELECT 1
          FROM "items" AS items_row_2
          WHERE items_row_2."kind" = 'folder'
          AND items_row_2."id" = items_row."id"
          AND ((EXISTS (
                SELECT 1
                FROM "team_root_folders" AS team_root_folders_row_2
                JOIN "team_roles" AS team_roles_row_3 ON team_roles_row_3."team_id" = team_root_folders_row_2."team_id"
                WHERE team_root_folders_row_2."item_id" = items_row."id"
                AND team_roles_row_3."user_id" = $1::uuid
                AND team_roles_row_3."role" IN ('member', 'lead')
              )
              OR EXISTS (
                SELECT 1
                FROM "archive_root_folders" AS archive_root_folders_row
                WHERE archive_root_folders_row."item_id" = items_row."id"
                AND archive_root_folders_row."user_id" = $1::uuid
              ))
            OR (EXISTS (
                SELECT 1
                FROM "organization_roles" AS organization_roles_row
                WHERE organization_roles_row."user_id" = $1::uuid
                AND organization_roles_row."organization_id" = $2::uuid
                AND organization_roles_row."role" IN ('staff', 'admin')
              )
              AND (EXISTS (
                  SELECT 1
                  FROM "module_root_folders" AS module_root_folders_row_3
                  WHERE module_root_folders_row_3."item_id" = items_row."id"
                  AND module_root_folders_row_3."organization_id" = $2::uuid
                  AND module_root_folders_row_3."module" IN ('projects', 'notes', 'archives')
                )
                OR EXISTS (
                  SELECT 1
                  FROM "organization_system_folders" AS organization_system_folders_row
                  WHERE organization_system_folders_row."item_id" = items_row."id"
                  AND organization_system_folders_row."organization_id" = $2::uuid
                )))
            OR (EXISTS (
                SELECT 1
                FROM "organization_roles" AS organization_roles_row_2
                WHERE organization_roles_row_2."role" IS NOT NULL
                AND organization_roles_row_2."user_id" = $1::uuid
                AND organization_roles_row_2."organization_id" = $2::uuid
              )
              AND (EXISTS (
                  SELECT 1
                  FROM "module_root_folders" AS module_root_folders_row_4
                  WHERE module_root_folders_row_4."item_id" = items_row."id"
                  AND module_root_folders_row_4."module" = 'workspaces'
                  AND module_root_folders_row_4."organization_id" = $2::uuid
                ))))
        )))
  ))
