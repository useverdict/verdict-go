-- Parameters: [["00000000-0000-0000-0000-000000000001","00000000-0000-0000-0000-000000000002","00000000-0000-0000-0000-000000000003","00000000-0000-0000-0000-000000000004","00000000-0000-0000-0000-000000000005","00000000-0000-0000-0000-000000000006","00000000-0000-0000-0000-000000000007"],"00000000-0000-0000-0000-000000000091","00000000-0000-0000-0000-000000000098"]

SELECT value::text
FROM (
  SELECT allowed.value AS "value"
  FROM (
    WITH filter_candidates(native) AS (
      SELECT id
      FROM unnest($1::uuid[]) AS candidate(id)
    )
    SELECT DISTINCT is_within_row."descendant_id" AS value
    FROM "item_lineage" AS is_within_row
    JOIN "items" AS belongs_to_row ON belongs_to_row."id" = is_within_row."descendant_id"
    CROSS JOIN "active_users" AS is_active_row
    WHERE is_within_row."ancestor_id" IS NOT NULL
    AND ((EXISTS (
          SELECT 1
          FROM "item_shares" AS user_share_row
          WHERE user_share_row."user_id" = $2::uuid
          AND user_share_row."role" = 'editor'
          AND user_share_row."item_id" = is_within_row."ancestor_id"
        )
        OR EXISTS (
          SELECT 1
          FROM "team_shares" AS shared_with_team_row
          JOIN "team_roles" AS has_team_role_row ON has_team_role_row."team_id" = shared_with_team_row."team_id"
          WHERE shared_with_team_row."item_id" = is_within_row."ancestor_id"
          AND shared_with_team_row."role" = 'editor'
          AND has_team_role_row."user_id" = $2::uuid
          AND has_team_role_row."role" IN ('member', 'lead')
        )
        OR EXISTS (
          SELECT 1
          FROM "group_shares" AS shared_with_group_row
          CROSS JOIN "linked_profiles" AS linked_profile_row
          JOIN "group_profiles" AS group_profile_row ON group_profile_row."profile_id" = linked_profile_row."profile_id"
          AND group_profile_row."group_id" = shared_with_group_row."group_id"
          WHERE shared_with_group_row."item_id" = is_within_row."ancestor_id"
          AND shared_with_group_row."role" = 'editor'
          AND linked_profile_row."user_id" = $2::uuid
        )
        OR EXISTS (
          SELECT 1
          FROM "team_root_folders" AS team_root_folder_row
          JOIN "team_roles" AS has_team_role_row_2 ON has_team_role_row_2."team_id" = team_root_folder_row."team_id"
          WHERE team_root_folder_row."item_id" = is_within_row."ancestor_id"
          AND has_team_role_row_2."user_id" = $2::uuid
          AND has_team_role_row_2."role" IN ('lead', 'owner')
        )
        OR EXISTS (
          SELECT 1
          FROM "personal_root_folders" AS personal_root_folder_row
          WHERE personal_root_folder_row."item_id" = is_within_row."ancestor_id"
          AND personal_root_folder_row."user_id" = $2::uuid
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
            AND module_root_folder_row."module" = 'shared_templates'
            AND module_root_folder_row."organization_id" = $3::uuid
          ))))
    AND belongs_to_row."organization_id" = $3::uuid
    AND is_active_row."user_id" = $2::uuid
    AND NOT EXISTS (
      SELECT 1
      FROM "suspended_users" AS is_suspended_row
      WHERE is_suspended_row."user_id" = $2::uuid
    )
    AND EXISTS (
      SELECT 1
      FROM filter_candidates
      WHERE is_within_row."descendant_id" = filter_candidates.native
    )
  ) AS allowed
) AS filtered
