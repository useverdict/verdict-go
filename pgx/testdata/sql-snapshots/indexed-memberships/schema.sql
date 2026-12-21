CREATE TABLE memberships (
  user_id text,
  team_id text
);
CREATE INDEX membership_lookup ON memberships(user_id, team_id);
CREATE VIEW visible_memberships AS SELECT user_id, team_id FROM memberships;

INSERT INTO memberships VALUES ('alice','infra'),('alice','infra'),('bob','ops');
