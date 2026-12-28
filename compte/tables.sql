-- À créer une fois (MySQL). Aucune colonne ne contient de nom, d'e-mail, de pseudo ou de texte lisible.
CREATE TABLE comptes(id CHAR(64) PRIMARY KEY,preuve VARCHAR(255) NOT NULL,cle VARCHAR(255) NOT NULL,preuve_s VARCHAR(255) NOT NULL,cle_s VARCHAR(255) NOT NULL,dossier MEDIUMTEXT NOT NULL,version INT NOT NULL,cree BIGINT NOT NULL,vu BIGINT NOT NULL);
CREATE TABLE sessions(jeton CHAR(64) PRIMARY KEY,compte CHAR(64) NOT NULL,fin BIGINT NOT NULL);
CREATE TABLE essais(cle VARCHAR(80) NOT NULL,fin BIGINT NOT NULL);
CREATE INDEX i_sessions ON sessions(compte);
CREATE INDEX i_essais ON essais(cle);
