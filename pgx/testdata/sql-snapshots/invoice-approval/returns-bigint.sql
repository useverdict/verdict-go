-- Parameters: ["00000000-0000-0000-0000-000000000001","open"]

SELECT 'integer'::text AS t0_tag, (invoice_status_row_2.c1)::text COLLATE "C" AS t0_value
FROM (
  SELECT DISTINCT 1
  FROM "approvers" AS approvers_row
  WHERE approvers_row."user_id" = $1::uuid
  AND approvers_row."invoice_id" = $2::text
) AS approver_row(unit)
CROSS JOIN (
  SELECT DISTINCT invoice_status_row."amount"
  FROM "invoice_status" AS invoice_status_row
  WHERE invoice_status_row."invoice_id" = $2::text
  AND invoice_status_row."amount" IS NOT NULL
  AND invoice_status_row."open" = ('true'::text)::boolean
) AS invoice_status_row_2(c1)
