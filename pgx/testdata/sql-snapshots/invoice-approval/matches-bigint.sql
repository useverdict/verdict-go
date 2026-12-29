-- Parameters: ["00000000-0000-0000-0000-000000000001","open","9223372036854775807"]

SELECT (EXISTS (
    SELECT 1
    FROM "approvers" AS approver_row
    CROSS JOIN "invoice_status" AS invoice_status_row_2
    WHERE approver_row."user_id" = $1::uuid
    AND approver_row."invoice_id" = $2::text
    AND invoice_status_row_2."invoice_id" = $2::text
    AND invoice_status_row_2."amount" = ($3::text)::bigint
    AND invoice_status_row_2."open" = ('true'::text)::boolean
  )) AS result
