CREATE TABLE approvers(user_id uuid,invoice_id text);
CREATE TABLE invoice_status(invoice_id text,amount bigint,open boolean);
INSERT INTO approvers VALUES ('00000000-0000-0000-0000-000000000001','open'),('00000000-0000-0000-0000-000000000001','closed');
INSERT INTO invoice_status VALUES ('open',9223372036854775807,true),('closed',17,false);
