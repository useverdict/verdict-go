-- Parameters: ["carol","agenda"]

SELECT EXISTS (
  SELECT 1
  FROM "household_members" AS household_member_row
  JOIN "meetings" AS meeting_row ON meeting_row."household_id" COLLATE "C" = household_member_row."household_id"
  JOIN "tasks" AS task_row ON task_row."meeting_id" COLLATE "C" = meeting_row."meeting_id"
  WHERE household_member_row."member_id" = $1::text
  AND task_row."task_id" = $2::text
) AS result
