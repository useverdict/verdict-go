CREATE TABLE sqlc_documents (
    id uuid PRIMARY KEY,
    parent_id uuid REFERENCES sqlc_documents(id) ON DELETE SET NULL,
    title text NOT NULL
);

CREATE TABLE sqlc_document_grants (
    actor_id uuid NOT NULL,
    document_id uuid NOT NULL REFERENCES sqlc_documents(id) ON DELETE CASCADE,
    organization_id uuid NOT NULL
);

CREATE TABLE sqlc_document_edits (
    actor_id uuid NOT NULL,
    document_id uuid NOT NULL REFERENCES sqlc_documents(id) ON DELETE CASCADE,
    organization_id uuid NOT NULL
);

CREATE TABLE sqlc_service_grants (
    service_id uuid NOT NULL,
    document_id uuid NOT NULL REFERENCES sqlc_documents(id) ON DELETE CASCADE,
    organization_id uuid NOT NULL
);

CREATE TABLE sqlc_users (
    id uuid PRIMARY KEY
);

CREATE TABLE sqlc_legacy_grants (
    actor_id uuid NOT NULL,
    document_id text NOT NULL,
    organization_id uuid NOT NULL
);
