-- Parameters: ["00000000-0000-0000-0000-000000000001","open"]

SELECT 'integer'::text AS t0_tag, invoice_status_row."amount"::text COLLATE "C" AS t0_value
FROM (
  SELECT DISTINCT "user_id", "invoice_id" COLLATE "C" AS "invoice_id"
  FROM "approvers"
  WHERE "user_id" IS NOT NULL
  AND "invoice_id" IS NOT NULL
) AS approver_row
CROSS JOIN (
  SELECT DISTINCT "invoice_id" COLLATE "C" AS "invoice_id", "amount", "open"
  FROM "invoice_status"
  WHERE "invoice_id" IS NOT NULL
  AND "amount" IS NOT NULL
  AND "open" IS NOT NULL
) AS invoice_status_row
WHERE approver_row."user_id" = $1::uuid
AND approver_row."invoice_id" = $2::text
AND invoice_status_row."invoice_id" = $2::text
AND invoice_status_row."open" = 'true'::text::boolean
