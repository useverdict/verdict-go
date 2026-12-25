-- Parameters: ["carol","agenda"]

SELECT (EXISTS (
    SELECT 1
    FROM "tasks" AS task_row
    JOIN (
      SELECT meeting_row."meeting_id"::text COLLATE "C"
      FROM "meetings" AS meeting_row
      JOIN (
        SELECT household_members_row."household_id"::text COLLATE "C"
        FROM "household_members" AS household_members_row
        WHERE household_members_row."household_id" IS NOT NULL
        AND household_members_row."member_id" = $1::text
      ) AS has_permission_row("household") ON has_permission_row."household" COLLATE "C" = meeting_row."household_id"
      WHERE meeting_row."meeting_id" IS NOT NULL
    ) AS has_permission_row_2("meeting") ON has_permission_row_2."meeting" COLLATE "C" = task_row."meeting_id"
    WHERE task_row."task_id" = $2::text
  )) AS result
