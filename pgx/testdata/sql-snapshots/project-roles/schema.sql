CREATE TABLE project_roles(actor_id text,project_id text,role text);
CREATE TABLE project_documents(document_id text,project_id text);
CREATE TABLE document_blocks(actor_id text,document_id text);
INSERT INTO project_roles VALUES ('alice','alpha','viewer'),('bob','alpha','editor'),('carol','beta','editor');
INSERT INTO project_roles VALUES ('dana','beta','viewer'),('dana','beta','editor'),('dana','beta','editor');
INSERT INTO project_documents VALUES ('overview','alpha'),('draft','alpha'),('roadmap','beta');
INSERT INTO document_blocks VALUES ('bob','draft');
