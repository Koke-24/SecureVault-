# SecureVault (Equipo 4)

Sistema distribuido de gestión, validación y autorización de órdenes financieras críticas con controles de seguridad nativos (*baked-in*), desarrollado en **Java (JDK 8)**, **JavaFX (FXML)**, **Sockets TCP/IP** y **MySQL**.

---

## 1. Arquitectura de 4 Capas

```
[SecureVault-Cliente (JavaFX)]
       │  Socket TCP (Cifrado Híbrido RSA + AES/IV + JWT)
       ▼
[ProxyMain (Puerto 5005)]  ◄── Rate Limiting + Max Buffer + PSK (Env Var)
       │  Socket TCP (Access Key ID + HmacSHA256)
       ▼
[ServidorMain (Puerto 5006)] ◄── Primitivas Inmutables + SHA256withRSA + AES Reposo
       │  JDBC (PreparedStatement + Usuario Menor Privilegio)
       ▼
[MySQL: securevault]
```

- **Raíz de composición en servidor:** [SecureVaultServidor.java](SecureVault-Servidor/src/securevault/servidor/SecureVaultServidor.java) inicia simultáneamente `ServidorMain` (puerto `5006`) y `ProxyMain` (puerto `5005`).
- **Cliente único por roles (FXML + Controladores):** [SecureVaultCliente.java](SecureVault-Cliente/src/securevault/cliente/SecureVaultCliente.java) carga `FXMLInicioSesion.fxml` y redirige según el rol autenticado a `FXMLOperador.fxml`, `FXMLAutorizador.fxml` o `FXMLAuditor.fxml`.

---

## 2. Ubicación de Archivos `.properties` (Visibles en NetBeans)

| Archivo | Ruta dentro de `src` | Propósito |
| :--- | :--- | :--- |
| `servidor.properties` | `SecureVault-Servidor/src/securevault/servidor/core/servidor.properties` | Credenciales BD (`sv_app`), puerto Core, llaves RSA del servidor, llaves públicas de usuarios, secreto JWT, PSK y llave AES en reposo. |
| `proxy.properties` | `SecureVault-Servidor/src/securevault/servidor/proxy/proxy.properties` | Puerto del Proxy (`5005`), host/puerto del Core, `accessKeyId`, `rateLimitPorSegundo`, `maxBufferBytes` y respaldo PSK (prioriza variable de entorno `SECUREVAULT_PROXY_PSK`). |
| `cliente.properties` | `SecureVault-Cliente/src/securevault/cliente/seguridad/cliente.properties` | IP y puerto del Proxy (`proxy.host`, `proxy.puerto`), llave pública RSA del servidor y llave privada RSA local del usuario. |

> Si se coloca un archivo `.properties` con el mismo nombre junto al `.jar` o en el directorio de trabajo, este tiene prioridad sobre el empaquetado en `src` (útil para cambiar `proxy.host` en pruebas entre 2 máquinas).

---

## 3. Controles de Seguridad, Bitácora y MFA

- **Bitácora de Seguridad (Logs):**
  - Persistencia en MySQL en la tabla `bitacora_seguridad` mediante [BitacoraDAO.java](SecureVault-Servidor/src/securevault/servidor/dao/BitacoraDAO.java), con encadenamiento criptográfico `SHA-256` (`hash_anterior` + `fecha` + `id_usuario` + `accion` + `detalle`).
  - El usuario MySQL `sv_app` tiene **únicamente `SELECT` e `INSERT`** (sin `UPDATE` ni `DELETE`) sobre `bitacora_seguridad`.
  - El módulo **Auditor** (`FXMLAuditorController.java`) consulta los registros y, al presionar **Validar**, verifica la cadena `SHA-256` elemento por elemento marcando `VÁLIDO` o `NO VÁLIDO (TAMPERING)`.
- **Autenticación Multifactor (MFA):**
  - Implementada en [GestorMFA.java](SecureVault-Servidor/src/securevault/servidor/seguridad/GestorMFA.java) (códigos aleatorios de 6 dígitos con vigencia de 2 minutos).
  - Se solicita en dos puntos: durante el inicio de sesión (`LOGIN` $\rightarrow$ `VERIFICAR_MFA`) y al **Aprobar** una orden como Autorizador (`SOLICITAR_MFA_AUTORIZACION` $\rightarrow$ `RESOLVER_ORDEN`).
  - Para pruebas locales y en LAN sin servidor SMTP externo, el código MFA generado se imprime en la consola de `SecureVaultServidor`.
- **No Repudio y Documentos:**
  - El **Operador** adjunta entre 1 y 5 documentos (`PDF`, `JPG`, `PNG`); **se firma digitalmente el proceso/orden (`SHA256withRSA`), no los documentos**.
  - El **Autorizador** puede abrir los documentos adjuntos y, al intentar **Aprobar**, el servidor valida primero la integridad y autenticidad de la firma del solicitante, el MFA y la firma del autorizador.

---

## 4. Puesta en Marcha y Pruebas en 2 Máquinas

1. **Base de datos (Máquina B):**
   Ejecutar [SecureVault_completo.sql](SecureVault_completo.sql) en MySQL 8. Esto crea la base `securevault`, el usuario `sv_app` (sin `root`) y 3 usuarios de prueba (contraseña para los tres: `Secure2026!`):
   - `operador1` (Rol: `OPERADOR`)
   - `autorizador1` (Rol: `AUTORIZADOR`)
   - `auditor1` (Rol: `AUDITOR`)
2. **Servidor + Proxy (Máquina B):**
   - Opcional: definir variable de entorno `SECUREVAULT_PROXY_PSK=SV_PSK_M2M_2026_EQUIPO4`.
   - Ejecutar `SecureVault-Servidor` desde NetBeans (arranca `ServidorMain` en `:5006` y `ProxyMain` en `:5005`).
3. **Cliente JavaFX (Máquina A):**
   - En `cliente.properties`, cambiar `proxy.host=127.0.0.1` por la IP de Máquina B.
   - Ejecutar `SecureVault-Cliente` desde NetBeans.

---

## 5. Documentación Entregable
- [Documentación de Ingeniería de Software (Casos de Uso y Secuencia)](docs/Documentacion_Ingenieria_Software.md)
- [Documentación Especializada de Seguridad y Protocolo de Pruebas](docs/Documentacion_Seguridad_y_Pruebas.md)
- [Guía de Estudio y Defensa para el Equipo](docs/Notas_Arquitectura_y_Defensa_Equipo4.md)
