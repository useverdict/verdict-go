-- Parameters: ["alice"]

SELECT 'identity:Task'::text AS t0_tag, task_row.c0 AS t0_value
FROM (
  SELECT DISTINCT household_member_row."household_id" COLLATE "C", household_member_row."member_id" COLLATE "C"
  FROM "household_members" AS household_member_row
  WHERE household_member_row."household_id" IS NOT NULL
  AND household_member_row."member_id" = $1::text
) AS household_member_row(c0, c1)
JOIN (
  SELECT DISTINCT meeting_row."meeting_id" COLLATE "C", meeting_row."household_id" COLLATE "C"
  FROM "meetings" AS meeting_row
  WHERE meeting_row."meeting_id" IS NOT NULL
  AND meeting_row."household_id" IS NOT NULL
) AS meeting_row(c0, c1) ON meeting_row.c1 COLLATE "C" = household_member_row.c0
JOIN (
  SELECT DISTINCT task_row."task_id" COLLATE "C", task_row."meeting_id" COLLATE "C"
  FROM "tasks" AS task_row
  WHERE task_row."task_id" IS NOT NULL
  AND task_row."meeting_id" IS NOT NULL
) AS task_row(c0, c1) ON task_row.c1 COLLATE "C" = meeting_row.c0
