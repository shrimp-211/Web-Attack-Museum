-- Synthetic honeypot database dump (no real data)
CREATE TABLE customers (id INT PRIMARY KEY, name VARCHAR(128), email VARCHAR(128));
INSERT INTO customers VALUES (1,'Contoso Ltd','ops@contoso.example');
INSERT INTO customers VALUES (2,'Fabrikam','it@fabrikam.example');
CREATE TABLE users (id INT PRIMARY KEY, username VARCHAR(64), password_hash VARCHAR(128));
INSERT INTO users VALUES (1,'admin','$6$HPLAB$synthetichash0001');
INSERT INTO users VALUES (2,'svc_backup','$6$HPLAB$synthetichash0002');
