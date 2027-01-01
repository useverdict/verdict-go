-- Parameters: ["open","9223372036854775807","00000000-0000-0000-0000-000000000001"]

SELECT EXISTS (
  SELECT 1
  FROM "invoice_status" AS invoice_status_row
  CROSS JOIN "approvers" AS approver_row
  WHERE invoice_status_row."invoice_id" = $1::text
  AND invoice_status_row."amount" = ($2::text)::bigint
  AND invoice_status_row."open" = ('true'::text)::boolean
  AND approver_row."user_id" = $3::uuid
  AND approver_row."invoice_id" = $1::text
) AS result
