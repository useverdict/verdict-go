-- Parameters: ["alice"]

SELECT 'identity:Task'::text AS t0_tag, task_row.c0 AS t0_value
FROM (
  SELECT DISTINCT tasks_row."task_id"::text COLLATE "C", tasks_row."meeting_id"::text COLLATE "C"
  FROM "tasks" AS tasks_row
  WHERE tasks_row."task_id" IS NOT NULL
  AND tasks_row."meeting_id" IS NOT NULL
) AS task_row(c0, c1)
JOIN (
  SELECT meeting_row.c0
  FROM (
    SELECT DISTINCT meetings_row."meeting_id"::text COLLATE "C", meetings_row."household_id"::text COLLATE "C"
    FROM "meetings" AS meetings_row
    WHERE meetings_row."meeting_id" IS NOT NULL
    AND meetings_row."household_id" IS NOT NULL
  ) AS meeting_row(c0, c1)
  JOIN (
    SELECT household_member_row.c0
    FROM (
      SELECT DISTINCT household_members_row."household_id"::text COLLATE "C"
      FROM "household_members" AS household_members_row
      WHERE household_members_row."household_id" IS NOT NULL
      AND household_members_row."member_id" = $1::text
    ) AS household_member_row(c0)
  ) AS has_permission_row("household") ON has_permission_row."household" = meeting_row.c1
) AS has_permission_row_2("meeting") ON has_permission_row_2."meeting" = task_row.c1
