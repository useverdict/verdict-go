CREATE TABLE grants(actor text,folder text);
CREATE TABLE parents(child text,parent text);
INSERT INTO grants VALUES ('alice','root');
INSERT INTO parents VALUES ('child','root'),('orphan','elsewhere');
