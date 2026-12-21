CREATE TABLE direct_grants(user_id text, document_id text);
CREATE TABLE shared_grants(user_id text, document_id text);
CREATE TABLE parents(child text,parent text);
CREATE TABLE blocks(user_id text,document_id text);
INSERT INTO direct_grants VALUES ('alice','root');
INSERT INTO shared_grants VALUES ('alice','root');
INSERT INTO parents VALUES ('leaf','root'),('blocked','root');
INSERT INTO blocks VALUES ('alice','blocked');
