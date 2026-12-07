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

-- Usuarios de prueba (Password para los 3: Secure2026!)
INSERT INTO usuarios (id_usuario, usuario, hash_password, salt, secreto_mfa, llave_publica, id_rol, activo, intentos_fallidos) VALUES
  (1, 'operador1', 'MJCoEm/KBYypZFZmw8zNvrPMoKW6jSJ6FOw0TMOWnkA=', 'OvSNhpc+TRwopLlHX9ui/g==', 'operador1@securevault.local', 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAiFs6HyLqSYM6uNIGHQmb5wrDr5Di+6fn0sbCV7ID+QQri04GV4DDUDMAROPJCkKsSQOnpx8PUahrQ1kuH7LDy47lFkegYzRhpnO1Ji/Rqi3nVKAlA0cqB82+9kVhmm6hzxkEVgYthJ7RxlewK+5UL3Dya1FgVxIX3oG1MBkffFSP6WhD9gKhVso+1jPm7kzjVshgATYkT7t1QazAdTqcLUAeGYGZlKgwdv2bTMuoFno9X3aPyJB+ZEUI8HNjZN/EVAAFxRoipuq4NJiHZ9le5u9E47zLw1drwdRxSeFnN9+VtivyioNARZDgjkZUBfgFJ8/AhXEa2uxfUK6AAYpr7QIDAQAB', 1, 1, 0),
  (2, 'autorizador1', 'wahMXSSQ9SWt+dWooD+GlXubSFP6sM1SHXcdFwbnchI=', 'IGOEx3oRDu2s7cgVIZb83w==', 'autorizador1@securevault.local', 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuMZnQzxwtPqP9gsptYrUYZFqWQEC9oa4TMDCYOcxva0zJINq4TR7OLRBses3GTJzOn+GVdUlSWTaBP+68vo0uXAjdA4eD+woGXcFP0lReDZImTTnwmbo0OrdOprgD5ZunegF0wYekY4f0DwBxx/M8E/q+dsArjeUdp02COBnKBIkclPOniYpxens/p3dmWVcHOyZG/tAduDUUgzqXag2eU4335Bx/+Fe68WGN6an4TmDHMTE4KMPjC1xfiexs/kTj6GlCGX4IFkmi2pX+6f48vFSxh+KNI8VWpUG4e4Jxw/UIDekLzssd1OIQgCRDjhu+669UFbF+y3MSU8onlXU1QIDAQAB', 2, 1, 0),
  (3, 'auditor1', 'w2T/+jF5MwK7hIxZAA7rzps8naMBkKkLtrLLjHVNDrk=', 'B2CQgHaIVENwRbQddm0WMg==', 'auditor1@securevault.local', 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAhis/srPXikpV1EIPUetcZNmBg+nzViWsTbC6QDKGeMsTevh0XGxObnb5OHIAYqVV6MD+TN2vNAqnMDFjfAqlFA4H030mqebPEr1wW6Uqs2MAYCd99L0Q6pQrjLuw2UkoZ+S5VY07+Gk55kvvcvNumBrZFq185mxTwdQRkUa8Nkz+A3jYPMbu7aStmKyAnt51mH/iQ6IXOoeIZggV/pthENMosxOiH3yVMIEJPkyvfPPqC6t5F/CfKsvSUP0V6ovj8gOSMKDmv3qCsVTs2IG3Pd8r5+HsP+q56fDm23te6P7VtE5mwRSf/ERM60i04clIIGXDfRsti8G8u2GedcaOewIDAQAB', 3, 1, 0);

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
