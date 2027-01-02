-- self-join | params: 1
SELECT EXISTS (SELECT 1 FROM "doc_org" AS s2 WHERE CASE WHEN typeof(s2."c0") = 'text' OR s2."c0" IS NULL THEN 1 ELSE json_type('!') END AND CASE WHEN typeof(s2."c1") = 'text' OR s2."c1" IS NULL THEN 1 ELSE json_type('!') END AND s2."c1" IS NOT NULL AND s2."c0" COLLATE BINARY = CAST(?1 AS TEXT)) AS result

-- deny | params: 1
SELECT DISTINCT CAST('identity:Document' AS TEXT) AS t0_tag, CAST('a' AS TEXT) COLLATE BINARY AS t0_value FROM "admin" AS s2 WHERE CASE WHEN typeof(s2."c0") = 'text' OR s2."c0" IS NULL THEN 1 ELSE json_type('!') END AND s2."c0" COLLATE BINARY = CAST(?1 AS TEXT)

-- partial | params: 1
SELECT DISTINCT CAST('identity:Document' AS TEXT) AS t0_tag, permitted.value COLLATE BINARY AS t0_value FROM (SELECT CAST('a' AS TEXT) AS value FROM "admin" AS s2 WHERE CASE WHEN typeof(s2."c0") = 'text' OR s2."c0" IS NULL THEN 1 ELSE json_type('!') END AND s2."c0" COLLATE BINARY = CAST(?1 AS TEXT)
UNION ALL
SELECT CAST('a' AS TEXT) AS value FROM "guest" AS s3 WHERE CASE WHEN typeof(s3."c0") = 'text' OR s3."c0" IS NULL THEN 1 ELSE json_type('!') END AND s3."c0" COLLATE BINARY = CAST(?1 AS TEXT) EXCEPT SELECT CAST('a' AS TEXT) AS value FROM "contractor" AS s4 WHERE CASE WHEN typeof(s4."c0") = 'text' OR s4."c0" IS NULL THEN 1 ELSE json_type('!') END AND s4."c0" COLLATE BINARY = CAST(?1 AS TEXT)) AS permitted

-- implication | params: 1
SELECT EXISTS (SELECT 1 FROM "member" AS s2 WHERE CASE WHEN typeof(s2."c0") = 'text' OR s2."c0" IS NULL THEN 1 ELSE json_type('!') END AND s2."c0" COLLATE BINARY = CAST(?1 AS TEXT)) AS result

-- present | params: 1
SELECT EXISTS (SELECT 1 FROM "doc_org" AS s2 WHERE CASE WHEN typeof(s2."c0") = 'text' OR s2."c0" IS NULL THEN 1 ELSE json_type('!') END AND CASE WHEN typeof(s2."c1") = 'text' OR s2."c1" IS NULL THEN 1 ELSE json_type('!') END AND s2."c1" IS NOT NULL AND s2."c0" COLLATE BINARY = CAST(?1 AS TEXT)) AS result

-- absent | params: 2
SELECT EXISTS (SELECT 1 FROM "doc_org" AS s2 JOIN (SELECT a0.value AS "v0" FROM json_each(?1) AS a0) AS s3 ON s3.v0 COLLATE BINARY = s2."c1" WHERE CASE WHEN typeof(s2."c0") = 'text' OR s2."c0" IS NULL THEN 1 ELSE json_type('!') END AND CASE WHEN typeof(s2."c1") = 'text' OR s2."c1" IS NULL THEN 1 ELSE json_type('!') END AND s2."c1" >= '' AND s2."c0" COLLATE BINARY = CAST(?2 AS TEXT)) AS result

-- distinct-elide | params: 0
SELECT CAST('identity:Document' AS TEXT) AS t0_tag, s2."c0" COLLATE BINARY AS t0_value FROM "document" AS s2 JOIN "link" AS s3 ON s3."c1" COLLATE BINARY = s2."c0" WHERE CASE WHEN typeof(s2."c0") = 'text' OR s2."c0" IS NULL THEN 1 ELSE json_type('!') END AND CASE WHEN typeof(s3."c0") = 'text' OR s3."c0" IS NULL THEN 1 ELSE json_type('!') END AND s3."c0" IS NOT NULL AND CASE WHEN typeof(s3."c1") = 'text' OR s3."c1" IS NULL THEN 1 ELSE json_type('!') END AND s3."c1" >= ''

-- duplicate-rows | params: 0
SELECT DISTINCT CAST('identity:Document' AS TEXT) AS t0_tag, s2."c0" COLLATE BINARY AS t0_value FROM "document" AS s2 JOIN "link" AS s3 ON s3."c1" COLLATE BINARY = s2."c0" WHERE CASE WHEN typeof(s2."c0") = 'text' OR s2."c0" IS NULL THEN 1 ELSE json_type('!') END AND CASE WHEN typeof(s3."c0") = 'text' OR s3."c0" IS NULL THEN 1 ELSE json_type('!') END AND s3."c0" IS NOT NULL AND CASE WHEN typeof(s3."c1") = 'text' OR s3."c1" IS NULL THEN 1 ELSE json_type('!') END AND s3."c1" >= ''

-- undetermined-key | params: 0
SELECT DISTINCT CAST('identity:Document' AS TEXT) AS t0_tag, s2."c0" COLLATE BINARY AS t0_value FROM "document" AS s2 JOIN "link" AS s3 ON s3."c1" COLLATE BINARY = s2."c0" WHERE CASE WHEN typeof(s2."c0") = 'text' OR s2."c0" IS NULL THEN 1 ELSE json_type('!') END AND CASE WHEN typeof(s3."c0") = 'text' OR s3."c0" IS NULL THEN 1 ELSE json_type('!') END AND s3."c0" IS NOT NULL AND CASE WHEN typeof(s3."c1") = 'text' OR s3."c1" IS NULL THEN 1 ELSE json_type('!') END AND s3."c1" >= ''
