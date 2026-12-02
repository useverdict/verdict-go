CREATE TABLE documents (
  id text PRIMARY KEY,
  workspace_id text NOT NULL,
  title text NOT NULL
);

CREATE TABLE workspace_members (
  user_id text NOT NULL,
  workspace_id text NOT NULL,
  PRIMARY KEY (user_id, workspace_id)
);

CREATE TABLE document_shares (
  document_id text NOT NULL REFERENCES documents(id),
  user_id text NOT NULL,
  PRIMARY KEY (document_id, user_id)
);

INSERT INTO documents (id, workspace_id, title) VALUES
  ('handbook', 'acme', 'Team handbook'),
  ('roadmap', 'acme', 'Product roadmap');

INSERT INTO workspace_members (user_id, workspace_id) VALUES ('alice', 'acme');
INSERT INTO document_shares (document_id, user_id) VALUES ('handbook', 'bob');
