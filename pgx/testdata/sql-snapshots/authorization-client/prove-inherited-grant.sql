-- Parameters: ["alice","leaf","read"]

WITH RECURSIVE "readable"("user", "document") AS (
  SELECT $1::text COLLATE "C", direct_grant_row."document_id"::text COLLATE "C"
  FROM "direct_grants" AS direct_grant_row
  WHERE direct_grant_row."document_id" IS NOT NULL
  AND direct_grant_row."user_id" = $1::text
  UNION
  SELECT $1::text COLLATE "C", shared_grant_row."document_id"::text COLLATE "C"
  FROM "shared_grants" AS shared_grant_row
  WHERE shared_grant_row."document_id" IS NOT NULL
  AND shared_grant_row."user_id" = $1::text
  UNION
  SELECT $1::text COLLATE "C", parent_row."child"::text COLLATE "C"
  FROM readable AS recursive_row
  JOIN "parents" AS parent_row ON parent_row."parent" COLLATE "C" = recursive_row."document"
  WHERE recursive_row."user" = $1::text
  AND parent_row."child" IS NOT NULL
),
proof_goals AS MATERIALIZED (
  SELECT (jsonb_build_array(jsonb_build_array('readable'::text, jsonb_build_array(jsonb_build_array('identity:User'::text, readable_row."user"), jsonb_build_array('identity:Document'::text, readable_row."document")), -2, 0, jsonb_build_object())) || jsonb_build_array(jsonb_build_array('allow'::text, jsonb_build_array(jsonb_build_array('identity:User'::text, $1::text), jsonb_build_array('string'::text, 'read'::text), jsonb_build_array('identity:Document'::text, $2::text)), 2, 1, jsonb_build_object('document'::text, jsonb_build_array(jsonb_build_array('identity:Document'::text, $2::text)), 'user'::text, jsonb_build_array(jsonb_build_array('identity:User'::text, $1::text))))))::text AS proof_steps
  FROM readable AS readable_row
  WHERE 'read'::text = $3::text
  AND readable_row."user" = $1::text
  AND readable_row."document" = $2::text
  LIMIT 1
)
SELECT jsonb_build_array(jsonb_build_array((
      SELECT jsonb_agg(proof_steps)
      FROM proof_goals
    ), (
      SELECT jsonb_agg(evidence.witness)
      FROM (
        SELECT (jsonb_build_array(jsonb_build_array('direct_grant'::text, jsonb_build_array(jsonb_build_array('identity:User'::text, direct_grant_row."user_id"), jsonb_build_array('identity:Document'::text, direct_grant_row."document_id")), -1, 0, jsonb_build_object())) || jsonb_build_array(jsonb_build_array('readable'::text, jsonb_build_array(jsonb_build_array('identity:User'::text, $1::text), jsonb_build_array('identity:Document'::text, direct_grant_row."document_id")), 0, 1, jsonb_build_object('document'::text, jsonb_build_array(jsonb_build_array('identity:Document'::text, direct_grant_row."document_id")), 'user'::text, jsonb_build_array(jsonb_build_array('identity:User'::text, $1::text)))))) AS witness
        FROM "direct_grants" AS direct_grant_row
        WHERE direct_grant_row."document_id" IS NOT NULL
        AND direct_grant_row."user_id" = $1::text
        AND EXISTS (
          SELECT 1
          FROM proof_goals
        )
        UNION ALL
        SELECT (jsonb_build_array(jsonb_build_array('shared_grant'::text, jsonb_build_array(jsonb_build_array('identity:User'::text, shared_grant_row."user_id"), jsonb_build_array('identity:Document'::text, shared_grant_row."document_id")), -1, 0, jsonb_build_object())) || jsonb_build_array(jsonb_build_array('readable'::text, jsonb_build_array(jsonb_build_array('identity:User'::text, $1::text), jsonb_build_array('identity:Document'::text, shared_grant_row."document_id")), 0, 1, jsonb_build_object('document'::text, jsonb_build_array(jsonb_build_array('identity:Document'::text, shared_grant_row."document_id")), 'user'::text, jsonb_build_array(jsonb_build_array('identity:User'::text, $1::text)))))) AS witness
        FROM "shared_grants" AS shared_grant_row
        WHERE shared_grant_row."document_id" IS NOT NULL
        AND shared_grant_row."user_id" = $1::text
        AND EXISTS (
          SELECT 1
          FROM proof_goals
        )
        UNION ALL
        SELECT (jsonb_build_array(jsonb_build_array('parent'::text, jsonb_build_array(jsonb_build_array('identity:Document'::text, parent_row."child"), jsonb_build_array('identity:Document'::text, parent_row."parent")), -1, 0, jsonb_build_object())) || jsonb_build_array(jsonb_build_array('readable'::text, jsonb_build_array(jsonb_build_array('identity:User'::text, recursive_row."user"), jsonb_build_array('identity:Document'::text, recursive_row."document")), -2, 0, jsonb_build_object())) || jsonb_build_array(jsonb_build_array('readable'::text, jsonb_build_array(jsonb_build_array('identity:User'::text, $1::text), jsonb_build_array('identity:Document'::text, parent_row."child")), 1, 2, jsonb_build_object('ancestor'::text, jsonb_build_array(jsonb_build_array('identity:Document'::text, recursive_row."document")), 'document'::text, jsonb_build_array(jsonb_build_array('identity:Document'::text, parent_row."child")), 'user'::text, jsonb_build_array(jsonb_build_array('identity:User'::text, $1::text)))))) AS witness
        FROM readable AS recursive_row
        JOIN "parents" AS parent_row ON parent_row."parent" COLLATE "C" = recursive_row."document"
        WHERE recursive_row."user" = $1::text
        AND parent_row."child" IS NOT NULL
        AND EXISTS (
          SELECT 1
          FROM proof_goals
        )
      ) AS evidence
    )))::text AS proof_steps
FROM proof_goals
LIMIT 1
