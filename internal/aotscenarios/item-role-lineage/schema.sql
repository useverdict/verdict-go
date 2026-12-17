CREATE TABLE items(id uuid PRIMARY KEY, organization_id uuid, kind text);
CREATE TABLE item_lineage(descendant_id uuid, ancestor_id uuid, PRIMARY KEY (descendant_id, ancestor_id));
CREATE TABLE item_shares(user_id uuid, role text, item_id uuid);
CREATE TABLE active_users(user_id uuid PRIMARY KEY);
CREATE TABLE suspended_users(user_id uuid);

INSERT INTO items
SELECT lpad(i::text, 32, '0')::uuid,
       CASE WHEN i = 7 THEN '00000000-0000-0000-0000-000000000097'::uuid
            ELSE '00000000-0000-0000-0000-000000000098'::uuid END,
       CASE WHEN i IN (1, 3, 5) THEN 'folder' ELSE 'item' END
FROM generate_series(1, 7) i;

INSERT INTO item_lineage SELECT id, id FROM items;
INSERT INTO item_lineage VALUES
  ('00000000-0000-0000-0000-000000000002', '00000000-0000-0000-0000-000000000001'),
  ('00000000-0000-0000-0000-000000000004', '00000000-0000-0000-0000-000000000003'),
  ('00000000-0000-0000-0000-000000000006', '00000000-0000-0000-0000-000000000005'),
  ('00000000-0000-0000-0000-000000000007', '00000000-0000-0000-0000-000000000001');
INSERT INTO item_shares VALUES
  ('00000000-0000-0000-0000-000000000091', 'editor', '00000000-0000-0000-0000-000000000003'),
  ('00000000-0000-0000-0000-000000000092', 'editor', '00000000-0000-0000-0000-000000000003'),
  ('00000000-0000-0000-0000-000000000093', 'editor', '00000000-0000-0000-0000-000000000003');
INSERT INTO active_users VALUES ('00000000-0000-0000-0000-000000000091'), ('00000000-0000-0000-0000-000000000092');
INSERT INTO suspended_users VALUES ('00000000-0000-0000-0000-000000000092');

CREATE TABLE team_shares(item_id uuid, role text, team_id uuid);
CREATE TABLE team_roles(user_id uuid, role text, team_id uuid);
CREATE TABLE group_shares(item_id uuid, role text, group_id uuid);
CREATE TABLE group_profiles(profile_id uuid, group_id uuid);
CREATE TABLE linked_profiles(user_id uuid, profile_id uuid);
CREATE TABLE team_root_folders(item_id uuid, team_id uuid);
CREATE TABLE personal_root_folders(item_id uuid, user_id uuid);
CREATE TABLE archive_root_folders(item_id uuid, user_id uuid);
CREATE TABLE module_root_folders(item_id uuid, module text, organization_id uuid);
CREATE TABLE organization_roles(user_id uuid, role text, organization_id uuid);
CREATE TABLE organization_system_folders(item_id uuid, organization_id uuid);

INSERT INTO team_roles VALUES
  ('00000000-0000-0000-0000-000000000091', 'member', '00000000-0000-0000-0000-000000000081'),
  ('00000000-0000-0000-0000-000000000091', 'lead', '00000000-0000-0000-0000-000000000081');
INSERT INTO team_shares VALUES
  ('00000000-0000-0000-0000-000000000001', 'viewer', '00000000-0000-0000-0000-000000000081');
INSERT INTO group_shares VALUES
  ('00000000-0000-0000-0000-000000000001', 'viewer', '00000000-0000-0000-0000-000000000082');
INSERT INTO group_profiles VALUES
  ('00000000-0000-0000-0000-000000000083', '00000000-0000-0000-0000-000000000082');
INSERT INTO linked_profiles VALUES
  ('00000000-0000-0000-0000-000000000091', '00000000-0000-0000-0000-000000000083');
INSERT INTO organization_roles VALUES
  ('00000000-0000-0000-0000-000000000091', 'admin', '00000000-0000-0000-0000-000000000098');
INSERT INTO module_root_folders VALUES
  ('00000000-0000-0000-0000-000000000005', 'projects', '00000000-0000-0000-0000-000000000098');


INSERT INTO item_shares VALUES
  ('00000000-0000-0000-0000-000000000095', 'viewer', '00000000-0000-0000-0000-000000000006'),
  ('00000000-0000-0000-0000-000000000095', 'editor', '00000000-0000-0000-0000-000000000006');
