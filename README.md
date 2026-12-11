# SecureVault

**SecureVault** es una plataforma distribuida para la emisión, validación y autorización de órdenes financieras críticas con controles de seguridad integrados desde la arquitectura (*baked-in*).

Proyecto final de la experiencia educativa **Aspectos de Seguridad para el Desarrollo de Software** de la **Universidad Veracruzana**.

### Equipo 4
- Jorge Araujo Hernández
- Pedro Enrique Sánchez Rodríguez
- César Daniel Ortega Castillejos

---

## Arquitectura del Sistema

El sistema opera bajo un modelo de **Confianza Cero** dividido en cuatro capas aisladas:

```
[Cliente Visual JavaFX (FXML)]
       │  Socket TCP (Cifrado Híbrido RSA + AES/CBC/IV + JWT)
       ▼
[Proxy / Firewall de Aplicación (:5005)]  ◄── SecureVault-Proxy (Rate Limiting + Max Buffer + PSK)
       │  Socket TCP (Autenticación M2M: Access Key ID + Timestamp + Nonce + HmacSHA256)
       ▼
[Servidor Central (127.0.0.1:5006)]       ◄── SecureVault-Servidor (Primitivas Inmutables + SHA256withRSA + AES)
       │  JDBC (PreparedStatement + Usuario Menor Privilegio)
       ▼
[Base de Datos MySQL: securevault]
```

- **Segregación de funciones (3 roles en un solo cliente):**
  - **Operador / Solicitante:** Registra órdenes con 1 a 5 documentos de respaldo (`PDF`, `JPG`, `PNG`) y firma digitalmente el proceso (`SHA256withRSA`).
  - **Autorizador / Supervisor:** Revisa órdenes y documentos adjuntos; al aprobar o rechazar verifica la integridad y autenticidad de la firma del solicitante, valida MFA con teclado virtual y firma la resolución.
  - **Oficial de Seguridad / Auditor:** Consulta `bitacora_seguridad` y valida elemento por elemento el encadenamiento `SHA-256` para detectar alteraciones (*Tampering*) y rupturas en la cadena.
- **Controles transversales:** Contraseñas con `PBKDF2WithHmacSHA256`, patrón *Read-Once Objects* (`char[]` / `byte[]` limpiados en memoria), tokens JWT con lista de revocación (`tokens_revocados`), MFA temporal (consola y correo SMTP configurable) y conexión a MySQL sin `root` (`sv_app`, únicamente `SELECT` e `INSERT` sobre `bitacora_seguridad`).

---

## Cómo Clonar y Ejecutar

1. **Clonar el repositorio:**
   ```bash
   git clone https://github.com/Koke-24/SecureVault-.git
   cd SecureVault-
   ```
2. **Base de datos (MySQL 8):**
   Ejecutar [SecureVault_completo.sql](SecureVault_completo.sql) para crear la base `securevault`, el usuario `sv_app` y los usuarios iniciales (`operador1` / `Operador#2026!`, `autorizador1` / `Autorizador$2026!`, `auditor1` / `Auditor%2026!`).
3. **Abrir en Apache NetBeans (JDK 8):**
   Abrir los proyectos `SecureVault-Servidor`, `SecureVault-Proxy` y `SecureVault-Cliente`.
4. **Configuración y variables de entorno:**
   Copiar las plantillas `*.properties.example` como `servidor.properties`, `proxy.properties` y `cliente.properties`. El sistema prioriza las variables de entorno `SECUREVAULT_PROXY_PSK`, `SECUREVAULT_JWT_SECRET`, `SECUREVAULT_AES_KEY`, `SECUREVAULT_HOST_BIND` y `SECUREVAULT_SMTP_*` sobre los archivos locales.
5. **Orden de ejecución:**
   - Iniciar `SecureVault-Servidor` (`ServidorMain` en `127.0.0.1:5006`).
   - Iniciar `SecureVault-Proxy` (`ProxyMain` en `:5005`).
   - Iniciar `SecureVault-Cliente`.

---

## Documentación
- [Documentación de Ingeniería de Software (Casos de Uso y Secuencia)](docs/Documentacion_Ingenieria_Software.md)
- [Documentación Especializada de Seguridad y Protocolo de Pruebas](docs/Documentacion_Seguridad_y_Pruebas.md)
- [Estándar de Código — SecureVault](docs/Estandar_Codigo_SecureVault.md)
