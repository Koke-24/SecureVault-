-- SecureVault - Script Completo de Base de Datos (Equipo 4)
CREATE DATABASE IF NOT EXISTS securevault DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
USE securevault;

DROP TABLE IF EXISTS documentos_orden;
DROP TABLE IF EXISTS ordenes;
DROP TABLE IF EXISTS tokens_revocados;
DROP TABLE IF EXISTS bitacora_seguridad;
DROP TABLE IF EXISTS usuarios;
DROP TABLE IF EXISTS roles;

CREATE TABLE roles (
  id_rol INT NOT NULL AUTO_INCREMENT,
  nombre VARCHAR(30) NOT NULL,
  PRIMARY KEY (id_rol),
  UNIQUE KEY nombre (nombre)
) ENGINE=InnoDB;

CREATE TABLE usuarios (
  id_usuario INT NOT NULL AUTO_INCREMENT,
  usuario VARCHAR(50) NOT NULL,
  hash_password VARCHAR(255) NOT NULL,
  salt VARCHAR(64) NOT NULL,
  secreto_mfa VARCHAR(255) NOT NULL,
  llave_publica TEXT NOT NULL,
  id_rol INT NOT NULL,
  activo TINYINT(1) NOT NULL DEFAULT '1',
  intentos_fallidos INT NOT NULL DEFAULT '0',
  PRIMARY KEY (id_usuario),
  UNIQUE KEY usuario (usuario),
  KEY id_rol (id_rol),
  CONSTRAINT usuarios_ibfk_1 FOREIGN KEY (id_rol) REFERENCES roles (id_rol)
) ENGINE=InnoDB;

CREATE TABLE ordenes (
  id_orden INT NOT NULL AUTO_INCREMENT,
  id_solicitante INT NOT NULL,
  monto_cifrado TEXT NOT NULL,
  beneficiario_cifrado TEXT NOT NULL,
  descripcion_cifrada TEXT NOT NULL,
  firma_solicitante TEXT NOT NULL,
  estado ENUM('PENDIENTE','APROBADA','RECHAZADA') NOT NULL DEFAULT 'PENDIENTE',
  id_autorizador INT DEFAULT NULL,
  firma_autorizador TEXT,
  fecha_creacion DATETIME NOT NULL,
  fecha_resolucion DATETIME DEFAULT NULL,
  PRIMARY KEY (id_orden),
  KEY id_solicitante (id_solicitante),
  KEY id_autorizador (id_autorizador),
  CONSTRAINT ordenes_ibfk_1 FOREIGN KEY (id_solicitante) REFERENCES usuarios (id_usuario),
  CONSTRAINT ordenes_ibfk_2 FOREIGN KEY (id_autorizador) REFERENCES usuarios (id_usuario)
) ENGINE=InnoDB;

CREATE TABLE documentos_orden (
  id_documento INT NOT NULL AUTO_INCREMENT,
  id_orden INT NOT NULL,
  nombre_archivo VARCHAR(255) NOT NULL,
  tipo_archivo VARCHAR(50) NOT NULL,
  contenido LONGBLOB NOT NULL,
  PRIMARY KEY (id_documento),
  KEY id_orden (id_orden),
  CONSTRAINT documentos_orden_ibfk_1 FOREIGN KEY (id_orden) REFERENCES ordenes (id_orden)
) ENGINE=InnoDB;

CREATE TABLE tokens_revocados (
  id INT NOT NULL AUTO_INCREMENT,
  token_hash CHAR(64) NOT NULL,
  fecha_revocacion DATETIME NOT NULL,
  fecha_expiracion DATETIME NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY token_hash (token_hash)
) ENGINE=InnoDB;

CREATE TABLE bitacora_seguridad (
  id_registro BIGINT NOT NULL AUTO_INCREMENT,
  fecha DATETIME NOT NULL,
  id_usuario INT DEFAULT NULL,
  accion VARCHAR(50) NOT NULL,
  detalle VARCHAR(500) NOT NULL,
  hash_anterior CHAR(64) NOT NULL,
  hash_registro CHAR(64) NOT NULL,
  PRIMARY KEY (id_registro)
) ENGINE=InnoDB;

-- Datos iniciales de Roles
INSERT INTO roles (id_rol, nombre) VALUES
  (1, 'OPERADOR'),
  (2, 'AUTORIZADOR'),
  (3, 'AUDITOR');

-- Usuarios de prueba (contraseña distinta por usuario, PBKDF2-HMAC-SHA256 120,000 iteraciones):
-- operador1    -> Operador#2026!
-- autorizador1 -> Autorizador$2026!
-- auditor1     -> Auditor%2026!
INSERT INTO usuarios (id_usuario, usuario, hash_password, salt, secreto_mfa, llave_publica, id_rol, activo, intentos_fallidos) VALUES
  (1, 'operador1', 'BsKZC/4m32b+ejWP3NBX7rWUuFmcyjPFEZ34WpO6wJk=', '+2goCLq73leJNUeyJO6QjA==', 'operador1@securevault.local', 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAh1ePF7MG7IJvt/bQPgy02KXq/5rrT7std/7TjWw62wRJq42GMXhDaHv/t8ePzj3Zcl/kqxCIi0/tIBZRLkU9w+BtG8EMivTO7kyZsKWeOheCSol7PuEjERBrL+FNN9DIEm3b0bjQjcftH1LPRbfmj8RhQhXGoB6wVuQz2nBT2ST3jeD1D/q6ejJd44wO4FQmY1mPegIXttt89dE0bl3wKBHuO5/AlVDouFDIL7BW3LwkS53n6ZzCqpBvfoCcUd4bu6q6QgM3+QsPyevDgmEIz0S4S74Z/Qbz235/D2ww2gQja7wwRSIR5Ezfz6ZciDOsfEkjkNNW4QRkf5FtmsvHDwIDAQAB', 1, 1, 0),
  (2, 'autorizador1', 'vgMREm/+b7QFJFwiSj2UVpUe3mrt2M460koWEq9H8Lo=', '/w39ehx73zU6skavzE5Daw==', 'autorizador1@securevault.local', 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAjoIE+4e6y7db6CpdemKRqx5dgiEfidIEnwZYT28zdBbAJMNFSvJ+zgCigDaCD4OSZu9gve0UdAdvYVJLEYJ5aE6GcNFRtEAIPoR4j2TvPD0vbBmi5Qddk8wwi2kItpP+5DPf2J9gYRgUS3P+lvvLq1Drcxu1MHe6HUvtXSBQO4xSJzqv9Mq+QfYZsbSIhSHISGknSsSluwSssz8EOOcooud/z9gFqJS+nSe+ibkNRu9Pqq+OUru0IuuijcXn7+gab+jslkeVVuQZJPQ8ynH5PiYn4ozBY8lWsJfFQd9SQjN/gKbL0YmhYjumrOmkCrMLypk4W0Fr2b63w+2x0709ewIDAQAB', 2, 1, 0),
  (3, 'auditor1', 'Cv8yqZrzbRNruphmWnHyzVJKd78SCJ+XEV3/zVHvtk8=', 'JZm8LOPfyEiCnP29x2JNoQ==', 'auditor1@securevault.local', 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtx0p2Le+MTHt8acu7a0Yt9T8hECUavyfdaJVigc1GOEVZgMazMGY/fHXbdTf0bTk8t0mDlO2JeOnBmq9ihg/oyM3k6aegothEom31Nu+fa9n5tq8BkEUM0yAZvuACz5OPv8vrG2yJnhnSrpAqluVgBUntHNmla4Wi0lqC3WT5i/C1MlR5nV4+o4RaqdGz8yz+fP4X3aU8bPcJxxMGdfnyFvYRHE3SPOEgzEGtaz3HU1/DrWZfig0Xy3QOfQkVTeph1EGFeKkflimyIA3xyUQR5AeAv0E8+PaS0nVn7/kk1F1lcpw+Cd7DCHsCKb5eSD1iFw4BRmHOORnlGhu1z5mXwIDAQAB', 3, 1, 0);

-- Usuario de Menor Privilegio (sin root)
CREATE USER IF NOT EXISTS 'sv_app'@'localhost' IDENTIFIED BY 'SecureVaultApp2026!';
CREATE USER IF NOT EXISTS 'sv_app'@'%' IDENTIFIED BY 'SecureVaultApp2026!';

GRANT SELECT, INSERT, UPDATE ON securevault.roles TO 'sv_app'@'localhost', 'sv_app'@'%';
GRANT SELECT, INSERT, UPDATE ON securevault.usuarios TO 'sv_app'@'localhost', 'sv_app'@'%';
GRANT SELECT, INSERT, UPDATE ON securevault.ordenes TO 'sv_app'@'localhost', 'sv_app'@'%';
GRANT SELECT, INSERT, UPDATE ON securevault.documentos_orden TO 'sv_app'@'localhost', 'sv_app'@'%';
GRANT SELECT, INSERT, UPDATE ON securevault.tokens_revocados TO 'sv_app'@'localhost', 'sv_app'@'%';

-- En bitacora_seguridad EXCLUSIVAMENTE SELECT e INSERT (sin UPDATE ni DELETE)
GRANT SELECT, INSERT ON securevault.bitacora_seguridad TO 'sv_app'@'localhost', 'sv_app'@'%';

FLUSH PRIVILEGES;
