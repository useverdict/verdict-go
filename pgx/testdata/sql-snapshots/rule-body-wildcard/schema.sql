CREATE TABLE secrets (
  id text PRIMARY KEY,
  env_id text,
  archived boolean NOT NULL
);

INSERT INTO secrets (id, env_id, archived) VALUES ('unassigned', NULL, FALSE);

INSERT INTO secrets VALUES ('assigned','prod',false);
