CREATE TABLE grants(actor text,resource text);
CREATE TABLE parents(child text,parent text);
CREATE TABLE documents(id text,rank integer);
INSERT INTO grants VALUES ('alice','root'),('alice','leaf');
INSERT INTO parents VALUES ('leaf','root'),('blocked','root');
INSERT INTO documents VALUES ('root',1),('leaf',2),('blocked',3),('missing',4);
