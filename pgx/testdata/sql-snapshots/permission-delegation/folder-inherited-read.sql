-- Parameters: ["bob","grandchild"]

WITH RECURSIVE "household_member"(c0, c1) AS (
  SELECT household_members_row."household_id"::text COLLATE "C", household_members_row."member_id"::text COLLATE "C"
  FROM "household_members" AS household_members_row
  WHERE household_members_row."household_id" IS NOT NULL
  AND household_members_row."member_id" IS NOT NULL
),
"meeting"(c0, c1) AS (
  SELECT meetings_row."meeting_id"::text COLLATE "C", meetings_row."household_id"::text COLLATE "C"
  FROM "meetings" AS meetings_row
  WHERE meetings_row."meeting_id" IS NOT NULL
  AND meetings_row."household_id" IS NOT NULL
),
"folder_admin"(c0, c1) AS (
  SELECT folder_admins_row."actor"::text COLLATE "C", folder_admins_row."folder"::text COLLATE "C"
  FROM "folder_admins" AS folder_admins_row
  WHERE folder_admins_row."actor" IS NOT NULL
  AND folder_admins_row."folder" IS NOT NULL
),
"has_permission"("user", "household") AS (
  SELECT household_member_row.c1, household_member_row.c0
  FROM "household_member" AS household_member_row
),
"has_permission_2"("user", c1, t2_tag, c2) AS (
  (
    SELECT household_member_row_2.c1, 'read'::text, 'identity:Household'::text, household_member_row_2.c0
    FROM "household_member" AS household_member_row_2
    UNION ALL
    SELECT has_permission_row_2."user", 'read'::text, 'identity:Meeting'::text, meeting_row_2.c0
    FROM "meeting" AS meeting_row_2
    JOIN "has_permission" AS has_permission_row_2 ON has_permission_row_2."household" = meeting_row_2.c1
    UNION ALL
    SELECT has_permission_row_3."user", 'read'::text, 'identity:Task'::text, task_row."task_id"::text COLLATE "C"
    FROM "tasks" AS task_row
    JOIN (
      SELECT has_permission_row."user", meeting_row.c0
      FROM "meeting" AS meeting_row
      JOIN "has_permission" AS has_permission_row ON has_permission_row."household" = meeting_row.c1
    ) AS has_permission_row_3("user", "meeting") ON has_permission_row_3."meeting" COLLATE "C" = task_row."meeting_id"
    WHERE task_row."task_id" IS NOT NULL
    UNION ALL
    SELECT folder_admin_row_2.c0, 'admin'::text, 'identity:Folder'::text, folder_admin_row_2.c1
    FROM "folder_admin" AS folder_admin_row_2
    UNION ALL
    SELECT folder_admin_row.c0, 'write'::text, 'identity:Folder'::text, folder_admin_row.c1
    FROM "folder_admin" AS folder_admin_row
    UNION ALL
    SELECT folder_grants_row."actor"::text COLLATE "C", 'read'::text, 'identity:Folder'::text, folder_grants_row."folder"::text COLLATE "C"
    FROM "folder_grants" AS folder_grants_row
    WHERE folder_grants_row."actor" IS NOT NULL
    AND folder_grants_row."folder" IS NOT NULL
  )
  UNION
  SELECT step.*
  FROM "has_permission_2" AS recursive_row
  CROSS JOIN LATERAL (
    SELECT recursive_row."user", 'read'::text, 'identity:Folder'::text, parent_row."child"::text COLLATE "C"
    FROM "folder_parents" AS parent_row
    WHERE recursive_row.c1 = 'read'
    AND (recursive_row.t2_tag = 'identity:Folder'::text
      AND recursive_row.c2 COLLATE "C" = parent_row."parent")
    AND parent_row."child" IS NOT NULL
  ) AS step
)
SELECT EXISTS (
  SELECT 1
  FROM "has_permission_2" AS has_permission_row_5
  WHERE has_permission_row_5."user" = $1::text
  AND has_permission_row_5.c1 = 'read'
  AND (has_permission_row_5.t2_tag = 'identity:Folder'::text
    AND has_permission_row_5.c2 = $2::text)
) AS result
