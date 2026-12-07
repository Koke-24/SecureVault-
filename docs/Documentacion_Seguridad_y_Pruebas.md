# Documentación Especializada de Seguridad y Pruebas — SecureVault (Equipo 4)

## 1. Matriz de Evaluación de Vulnerabilidades y Riesgos

| # | Debilidad (Bug) | Vulnerabilidad | Amenaza | Riesgo | Categoría OWASP Top 10 | Mitigación Implementada (Verificable en Código) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | Transmisión en claro de JSON y credenciales por Socket TCP. | Falta de cifrado en tránsito entre Cliente y Proxy. | Un atacante en la LAN realiza *Sniffing* (Wireshark) y captura contraseñas, tokens o montos. | **Alto** — Exposición de credenciales y datos financieros sensibles. | **A02:2021 – Cryptographic Failures** | Cifrado híbrido (`RSA/ECB/PKCS1Padding` + `AES/CBC/PKCS5Padding` con IV aleatorio de 16 bytes) en `CifradoHibridoUtil.java` y `GestorLlaves.java`. |
| 2 | Concatenación directa de entradas en consultas SQL. | Inyección SQL (SQLi) en login o creación/consulta de órdenes. | Un atacante inyecta `' OR '1'='1` o `UNION SELECT` para evadir autenticación o extraer tablas. | **Crítico** — Compromiso total de la base de datos. | **A03:2021 – Injection** | Uso estricto de `PreparedStatement` en `UsuarioDAO.java`, `OrdenDAO.java`, `BitacoraDAO.java` y `GestorTokens.java`, más validación previa con primitivas inmutables (`MontoPositivo`, `TextoSeguro`). |
| 3 | Aceptar tokens JWT sin verificar firma HMAC ni revocación. | Falsificación o reutilización de tokens de sesión. | Un atacante modifica `role` a `AUTORIZADOR` en el payload o reusa un token tras cerrar sesión. | **Crítico** — Escalación de privilegios y suplantación de identidad. | **A07:2021 – Identification and Authentication Failures** | `GestorTokens.java` valida firma `HmacSHA256` en tiempo constante (`MessageDigest.isEqual`), expiración `exp` y consulta `tokens_revocados` en MySQL. |
| 4 | Aceptar conexiones y tramas ilimitadas en el socket público. | Ausencia de control de tasa y tamaño máximo de buffer. | Un atacante lanza inundación de conexiones o envía un payload de cientos de MB para agotar memoria/CPU. | **Alto** — Denegación de Servicio (DoS) del servidor. | **A04:2021 – Insecure Design** | `ProxyMain.java` aplica *Rate Limiting* por IP (`20 req/s`) y lectura acotada `maxBufferBytes` (`10 MB`) antes de reenviar al backend. |
| 5 | Conexión de BD con `root` y bitácora sin verificación de integridad. | Modificación o borrado directo de registros en `bitacora_seguridad`. | Un atacante o administrador malicioso altera registros en MySQL para ocultar fraude (*Tampering*). | **Alto** — Pérdida de trazabilidad y evidencia forense. | **A09:2021 – Security Logging and Monitoring Failures** | Usuario MySQL de menor privilegio (`sv_app` sin `UPDATE` ni `DELETE` en `bitacora_seguridad`) + cadena `SHA-256` verificada elemento por elemento en `PanelAuditor.java`. |
| 6 | Almacenamiento de contraseñas y llaves privadas como `String` inmutables. | Permanencia de secretos en el heap de la JVM. | Volcado de memoria (*Memory Dump*) exponiendo contraseñas o llaves privadas en texto claro. | **Medio** — Filtración de secretos locales en memoria. | **A05:2021 – Security Misconfiguration** | Uso de `char[]` y `byte[]` sobreescritos inmediatamente con ceros (`Arrays.fill`) en `HashPassword.java`, `ReadOnceUtil.java` y `GestorLlaves.java`. |

---

## 2. Protocolo de Pruebas de Seguridad y Evidencias (Pentesting Controlado)

> [!NOTE]
> Ejecutar las pruebas con **Máquina B** corriendo MySQL + `ServidorMain` (puerto `5006`) + `ProxyMain` (puerto `5005`) y **Máquina A** corriendo `SecureVault-Cliente` apuntando a la IP de Máquina B en `cliente.properties`.

### Prueba 1: Anti-Sniffing (Tráfico Cifrado en Socket TCP)
- **Objetivo:** Comprobar que el tráfico entre Cliente y Proxy viaja cifrado e ilegible.
- **Procedimiento:**
  1. En Máquina A o B, abrir **Wireshark** y aplicar el filtro: `tcp.port == 5005`.
  2. Iniciar sesión en `SecureVault-Cliente` con `operador1` / `Secure2026!` y enviar una orden.
  3. En Wireshark, hacer clic derecho sobre un paquete hacia el puerto `5005` $\rightarrow$ *Follow* $\rightarrow$ *TCP Stream*.
- **Resultado Esperado (Evidencia a capturar):** Se observa únicamente el JSON del `SobreHibrido` (`llaveAesCifrada`, `iv`, `datosCifrados` en Base64), sin contraseñas, tokens ni montos en texto plano.

### Prueba 2: Integridad de Bitácora (Tampering en MySQL)
- **Objetivo:** Comprobar que el módulo Auditor detecta cualquier alteración manual en `bitacora_seguridad` elemento por elemento.
- **Procedimiento:**
  1. Generar actividad previa (login y creación de orden) para tener varios registros en `bitacora_seguridad`.
  2. Conectarse a MySQL con un usuario administrador (fuera de `sv_app`) y alterar manualmente un registro intermedio:
     ```sql
     UPDATE securevault.bitacora_seguridad
     SET detalle = 'MONTO ALTERADO MANUALMENTE'
     WHERE id_registro = 2;
     ```
  3. Iniciar sesión en `SecureVault-Cliente` como `auditor1` y presionar el botón **Validar** en `PanelAuditor`.
- **Resultado Esperado (Evidencia a capturar):** El registro `#2` (y los subsecuentes si se rompe el encadenamiento) se resaltan en rojo como **`NO VÁLIDO (TAMPERING)`**, mientras el registro `#1` permanece en verde como **`VÁLIDO`**.

### Prueba 3: No Repudio / Integridad de Token y Firma
- **Objetivo:** Comprobar que el Servidor Central rechaza inmediatamente cualquier manipulación de firma digital o token JWT.
- **Procedimiento:**
  1. Crear una orden válida como `operador1`.
  2. Para probar **Integridad de Firma**, alterar 1 carácter de `firma_solicitante` directamente en la tabla `ordenes` de MySQL (simulando manipulación) e intentar **Aprobar** dicha orden como `autorizador1`.
  3. Para probar **Integridad de Token**, copiar el JWT impreso en consola al iniciar sesión, ejecutar `securevault.cliente.pruebas.ClienteMalicioso`, pegar el token, presionar **Alterar 1 carácter en Payload** y luego **Enviar Token al Servidor**.
- **Resultado Esperado (Evidencia a capturar):** El servidor rechaza la operación con código **`403`** (`ALERTA DE SEGURIDAD: La firma digital del solicitante no es válida o los datos fueron alterados`) o **`401`** (`Token inválido o revocado`), y registra el incidente en `bitacora_seguridad`.
