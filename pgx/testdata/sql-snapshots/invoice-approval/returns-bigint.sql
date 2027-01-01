-- Parameters: ["open","00000000-0000-0000-0000-000000000001"]

SELECT 'integer'::text AS t0_tag, invoice_status_row.c1 AS t0_value
FROM "approvers" AS approver_row
CROSS JOIN (
  SELECT DISTINCT invoice_status_row."invoice_id" COLLATE "C", invoice_status_row."amount", invoice_status_row."open"
  FROM "invoice_status" AS invoice_status_row
  WHERE invoice_status_row."amount" IS NOT NULL
  AND invoice_status_row."invoice_id" = $1::text
  AND invoice_status_row."open" = ('true'::text)::boolean
) AS invoice_status_row(c0, c1, c2)
WHERE approver_row."user_id" = $2::uuid
AND approver_row."invoice_id" = $1::text
