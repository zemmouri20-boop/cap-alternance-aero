-- À créer une fois (MySQL). Aucune colonne ne contient de nom, d'adresse e-mail en clair ou de texte lisible.
CREATE TABLE comptes(id CHAR(64) PRIMARY KEY,preuve VARCHAR(255) NOT NULL,cle VARCHAR(255) NOT NULL,cle_r VARCHAR(255) NOT NULL,dossier MEDIUMTEXT NOT NULL,version INT NOT NULL,cree BIGINT NOT NULL,vu BIGINT NOT NULL);
CREATE TABLE sessions(jeton CHAR(64) PRIMARY KEY,compte CHAR(64) NOT NULL,fin BIGINT NOT NULL,reprise INT NOT NULL);
CREATE TABLE codes(id CHAR(64) NOT NULL,but VARCHAR(10) NOT NULL,h CHAR(64) NOT NULL,fin BIGINT NOT NULL,essais INT NOT NULL,PRIMARY KEY(id,but));
CREATE TABLE essais(cle VARCHAR(80) NOT NULL,fin BIGINT NOT NULL);
CREATE INDEX i_sessions ON sessions(compte);
CREATE INDEX i_essais ON essais(cle);
