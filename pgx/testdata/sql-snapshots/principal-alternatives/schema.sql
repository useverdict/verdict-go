CREATE TABLE user_grants(user_id text,document_id text);
CREATE TABLE service_grants(service_id text,document_id text);
INSERT INTO user_grants VALUES ('reviewer','draft');
INSERT INTO service_grants VALUES ('reviewer','status');
