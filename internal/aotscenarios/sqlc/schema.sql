CREATE TABLE sqlc_documents (
    id uuid PRIMARY KEY
);

CREATE TABLE sqlc_document_grants (
    actor_id uuid NOT NULL,
    document_id uuid NOT NULL REFERENCES sqlc_documents(id),
    organization_id uuid NOT NULL
);
