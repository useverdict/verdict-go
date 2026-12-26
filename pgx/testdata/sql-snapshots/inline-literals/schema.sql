CREATE TABLE memberships(actor text, team text, role text);
CREATE TABLE teams(team text, org text);
CREATE TABLE documents(id text, org text);
CREATE TABLE blocks(id text);
INSERT INTO memberships VALUES ('one','a','editor'),('one','b','admin'),('one','c','viewer'),('two','c','admin');
INSERT INTO teams VALUES ('a','first'),('b','second'),('c','third');
INSERT INTO documents VALUES ('a','first'),('b','second'),('c','third');
INSERT INTO blocks VALUES ('a'),('b');
