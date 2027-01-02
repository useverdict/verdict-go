-- self-join | params: 1
SELECT EXISTS (SELECT 1 FROM "doc_org" AS doc_org_row WHERE doc_org_row."c1" IS NOT NULL AND doc_org_row."c0" = $1::text) AS result

-- deny | params: 1
SELECT DISTINCT 'identity:Document'::text AS t0_tag, 'a'::text AS t0_value FROM "admin" AS admin_row WHERE admin_row."c0" = $1::text

-- partial | params: 1
SELECT DISTINCT 'identity:Document'::text AS t0_tag, permitted.value AS t0_value FROM (SELECT 'a'::text AS value FROM "admin" AS admin_row WHERE admin_row."c0" = $1::text
UNION ALL
SELECT 'a'::text AS value FROM "guest" AS guest_row WHERE guest_row."c0" = $1::text EXCEPT (SELECT 'a'::text AS value FROM "contractor" AS contractor_row WHERE contractor_row."c0" = $1::text)) AS permitted

-- implication | params: 1
SELECT EXISTS (SELECT 1 FROM "member" AS member_row WHERE member_row."c0" = $1::text) AS result

-- present | params: 1
SELECT EXISTS (SELECT 1 FROM "doc_org" AS doc_org_row WHERE doc_org_row."c1" IS NOT NULL AND doc_org_row."c0" = $1::text) AS result

-- absent | params: 2
SELECT EXISTS (SELECT 1 FROM "doc_org" AS doc_org_row JOIN unnest($1::text[]) AS rls_tenant_row(v0) ON rls_tenant_row.v0 COLLATE "C" = doc_org_row."c1" WHERE doc_org_row."c0" = $2::text) AS result

-- distinct-elide | params: 0
SELECT 'identity:Document'::text AS t0_tag, document_row."c0" AS t0_value FROM "document" AS document_row JOIN "link" AS link_row ON link_row."c1" COLLATE "C" = document_row."c0" WHERE link_row."c0" IS NOT NULL

-- duplicate-rows | params: 0
SELECT DISTINCT 'identity:Document'::text AS t0_tag, document_row."c0" AS t0_value FROM "document" AS document_row JOIN "link" AS link_row ON link_row."c1" COLLATE "C" = document_row."c0" WHERE link_row."c0" IS NOT NULL

-- undetermined-key | params: 0
SELECT DISTINCT 'identity:Document'::text AS t0_tag, document_row."c0" AS t0_value FROM "document" AS document_row JOIN "link" AS link_row ON link_row."c1" COLLATE "C" = document_row."c0" WHERE link_row."c0" IS NOT NULL
