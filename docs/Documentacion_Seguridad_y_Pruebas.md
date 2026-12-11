# Documentación Especializada de Seguridad y Pruebas — SecureVault (Equipo 4)

## 1. Matriz de Evaluación de Vulnerabilidades y Riesgos

| # | Debilidad (Bug) | Vulnerabilidad | Amenaza | Riesgo | Categoría OWASP Top 10: 2025 | Mitigación Implementada (Verificable en Código) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | Transmisión en claro de JSON y credenciales por Socket TCP o aceptación de respuestas sin cifrar. | Falta de confidencialidad e integridad en tránsito entre Cliente y Proxy. | Un atacante en la LAN realiza *Sniffing* (Wireshark) o MITM para capturar credenciales/tokens o inyectar respuestas falsas. | **Alto** — Exposición de credenciales y suplantación de respuestas. | **A04:2025 – Cryptographic Failures** | Cifrado híbrido (`RSA/ECB/PKCS1Padding` + `AES/CBC/PKCS5Padding` con IV aleatorio de 16 bytes) en `CifradoHibridoUtil.java` y `GestorLlaves.java`. `ConexionProxy.java` rechaza respuestas exitosas sin cifrar. |
| 2 | Concatenación directa de entradas en consultas SQL y carga de archivos sin validar firma binaria. | Inyección SQL (SQLi) o carga de archivos maliciosos disfrazados por extensión. | Un atacante inyecta SQL para evadir autenticación o adjunta ejecutables renombrados a `.pdf` con rutas `../`. | **Crítico** — Compromiso de base de datos o ejecución en cliente. | **A05:2025 – Injection** | `PreparedStatement` estricto en `UsuarioDAO.java`, `OrdenDAO.java`, `BitacoraDAO.java` y `GestorTokens.java`; primitivas inmutables (`MontoPositivo`, `TextoSeguro`, `ListaDocumentos` con validación de *magic bytes* y nombre). |
| 3 | Aceptar tokens JWT sin validar cabecera `alg`, firma o revocación, autenticación débil y reenvío de paquetes capturados. | Falsificación de tokens, reutilización tras cierre de sesión, acceso sin segundo factor o ataques de repetición (*Replay*). | Un atacante altera `role` en el payload, usa `alg: none`, fuerza contraseñas, elude el Proxy o reenvía un sobre cifrado capturado. | **Crítico** — Escalación de privilegios, suplantación y duplicación de órdenes. | **A07:2025 – Authentication Failures** | `HashPassword.java` (`PBKDF2WithHmacSHA256`, 120,000 iteraciones) con bloqueo tras 5 fallos, MFA por correo (`EmailService.java`) + `TecladoVirtual.java`, `GestorTokens.java` (`alg: HS256`, `HmacSHA256`, `exp` y `tokens_revocados`), `AntiReplayCache.java` y autenticación M2M (`HMAC-SHA256` con `proxy.psk`) en `ProxyMain.java` / `ServidorMain.java`. |
| 4 | Aceptar conexiones sin límite de tasa, buffer ni timeout de lectura en sockets expuestos. | Ausencia de control de tasa, tamaño de trama y tiempos de espera TCP. | Un atacante lanza inundación de conexiones, tramas de cientos de MB o conexiones abiertas sin datos (*Slowloris*). | **Alto** — Denegación de Servicio (DoS) del servidor. | **A06:2025 – Insecure Design** | `ProxyMain.java` (proyecto independiente `SecureVault-Proxy`) aplica *Rate Limiting* por IP (`20 req/s`), `maxBufferBytes` (`10 MB`) y `setSoTimeout`; `ServidorMain.java` limita trama a `12 MB` y aplica `setSoTimeout`. |
| 5 | Conexión de BD con `root`, acceso sin validación de rol en consultas y bitácora sin integridad encadenada ni registro de tokens rechazados. | Alteración o borrado directo en `bitacora_seguridad`, exposición de correos en logs o acceso indebido entre roles. | Un atacante altera/elimina registros en MySQL (*Tampering*), envía tokens manipulados sin dejar traza o consulta órdenes sin rol autorizado. | **Alto** — Pérdida de evidencia forense y divulgación de datos. | **A09:2025 – Security Logging and Alerting Failures** / **A01:2025 – Broken Access Control** | Cuenta MySQL `sv_app` (sin `UPDATE`/`DELETE` en `bitacora_seguridad`), registro de `TOKEN_INVALIDO` en `DespachadorPeticiones.java`, omisión de correos en logs de `EmailService.java`, validación combinada (`TAMPERING` / `CADENA ROTA`) en `FXMLAuditorController.java` y bloqueo de `LISTAR_ORDENES` por rol. |
| 6 | Secretos como `String` en memoria, placeholders sin validar y exposición o truncamiento de errores internos. | Permanencia de secretos en el heap, arranque con claves de plantilla o manejo inconsistente de excepciones. | Volcado de memoria (*Memory Dump*) o explotación de mensajes `500` con detalles de JDBC/SQL. | **Medio** — Filtración de secretos y detalles internos de infraestructura. | **A02:2025 – Security Misconfiguration** / **A10:2025 – Mishandling of Exceptional Conditions** | Patrón *Read-Once* (`char[]`/`byte[]` limpiados con `Arrays.fill`), validación obligatoria de secretos al arranque en `ConfigServidor.java` y `ProxyMain.java`, respuestas `500` genéricas en `ServidorMain.java` y alertas modales centralizadas en `AlertasUI.java`. |

---

## 2. Protocolo de Pruebas de Seguridad y Evidencias (Pentesting Controlado)

> [!NOTE]
> Ejecutar en orden: (1) MySQL + `SecureVault-Servidor` (`127.0.0.1:5006`), (2) `SecureVault-Proxy` (`:5005`) y (3) `SecureVault-Cliente` apuntando a la IP del Proxy en `cliente.properties`.

### Prueba 1: Anti-Sniffing (Tráfico Cifrado en Socket TCP)
* **Objetivo:** Comprobar que el tráfico entre Cliente y Proxy viaja cifrado e ilegible.
* **Procedimiento:**
  1. Abrir **Wireshark** y aplicar el filtro: `tcp.port == 5005`.
  2. Iniciar sesión en `SecureVault-Cliente` con `operador1` / `Operador#2026!` y enviar una orden.
  3. En Wireshark, seleccionar un paquete hacia el puerto `5005` $\rightarrow$ *Follow* $\rightarrow$ *TCP Stream*.
* **Resultado Esperado:** Se observa únicamente el JSON del `SobreHibrido` (`llaveAesCifrada`, `iv`, `datosCifrados` en Base64), sin contraseñas, tokens ni montos en texto plano.
* **Resultado obtenido:** se confirma el resultado esperado.
* **Evidencia:**

  ![Captura de tráfico TCP en Wireshark (puerto 5005)](Evidencias/Prueba1-Wireshark.png)
  *Figura 1. Captura de tráfico TCP en Wireshark filtrada por el puerto `5005` durante el envío de una petición.*

  ![Contenido de la trama TCP cifrada (SobreHibrido)](Evidencias/Prueba1-Trama.png)
  *Figura 2. Contenido de la trama TCP cifrada (`SobreHibrido` en Base64) sin exposición de credenciales, tokens ni datos en claro.*

### Prueba 2: Integridad de Bitácora (Tampering en MySQL)
* **Objetivo:** Comprobar que el módulo Auditor detecta cualquier alteración o eliminación manual en `bitacora_seguridad`.
* **Procedimiento:**
  1. Generar actividad previa (inicio de sesión y creación de orden) para contar con múltiples registros en `bitacora_seguridad`.
  2. Conectarse a MySQL con un usuario administrador (fuera de `sv_app`) y alterar manualmente un registro intermedio:
     ```sql
     UPDATE securevault.bitacora_seguridad
     SET detalle = 'MONTO ALTERADO MANUALMENTE'
     WHERE id_registro = 2;
     ```
  3. Iniciar sesión en `SecureVault-Cliente` como `auditor1` y presionar el botón **Validar** en `FXMLAuditorController`.
* **Resultado Esperado:** El registro `#1` permanece en verde como **`VÁLIDO`**, el registro `#2` alterado aparece resaltado en rojo como **`NO VÁLIDO (TAMPERING)`**, y los registros encadenados posteriores se muestran resaltados en rojo como **`NO VÁLIDO (CADENA ROTA)`**.
* **Resultado obtenido:** se confirma el resultado esperado.
* **Evidencia:**

  ![Estado original de bitacora_seguridad antes de la alteración](Evidencias/Prueba2-BitacoraSeguridadAntes.png)
  *Figura 3. Estado íntegro de la tabla `bitacora_seguridad` previo a la alteración manual en MySQL.*

  ![Estado de bitacora_seguridad después de alterar el registro en MySQL](Evidencias/Prueba2-BitacoraSeguridadDespues.png)
  *Figura 4. Alteración directa del campo `detalle` en el registro `#2` de `bitacora_seguridad`.*

  ![Resultado de validación en el módulo Auditor detectando tampering y cadena rota](Evidencias/Prueba2-Auditoria.png)
  *Figura 5. Validación en el módulo Auditor: registro `#1` válido, `#2` marcado como `NO VÁLIDO (TAMPERING)` y posteriores como `NO VÁLIDO (CADENA ROTA)`.*

### Prueba 3: No Repudio / Integridad de Token y Firma
* **Objetivo:** Comprobar que el Servidor Central rechaza cualquier manipulación de firma digital o token JWT.
* **Procedimiento:**
  1. Crear una orden válida como `operador1`.
  2. Para probar **Integridad de Firma**, alterar 1 carácter de `firma_solicitante` directamente en la tabla `ordenes` de MySQL e intentar **Aprobar** o **Rechazar** dicha orden como `autorizador1`.
  3. Para probar **Integridad de Token**, iniciar `SecureVault-Cliente` con `-Dsecurevault.debug=true` para copiar el JWT de consola, ejecutar `securevault.cliente.pruebas.ClienteMalicioso`, pegar el token, presionar **Alterar 1 carácter en Payload** y luego **Enviar Token al Servidor**.
* **Resultado Esperado:** El servidor rechaza la operación con código **`403`** (`ALERTA DE SEGURIDAD: La firma digital del solicitante no es válida o los datos fueron alterados`), manteniendo la orden bloqueada en `PENDIENTE`, o **`401`** (`Token inválido o revocado`), registrando el incidente en `bitacora_seguridad`.
* **Resultado obtenido:** se confirma el resultado esperado.
* **Evidencia:**

  ![Creación de orden financiera válida por el operador](Evidencias/Prueba3-NuevaOrden.png)
  *Figura 6. Registro de orden financiera válida y firmada digitalmente desde el módulo Operador.*

  ![Alteración manual de firma_solicitante en la tabla ordenes de MySQL](Evidencias/Prueba3-ModificacionFirma.png)
  *Figura 7. Modificación manual de un carácter en la columna `firma_solicitante` de la tabla `ordenes` en MySQL.*

  ![Rechazo 403 al intentar aprobar la orden con firma alterada](Evidencias/Prueba3-AprobacionRechazada.jpeg)
  *Figura 8. Alerta de seguridad (`403`) al intentar aprobar una orden cuya firma del solicitante fue alterada.*

  ![Rechazo 403 al intentar rechazar la orden con firma alterada](Evidencias/Prueba3-RechazoRechazado.jpeg)
  *Figura 9. Alerta de seguridad (`403`) al intentar rechazar una orden cuya firma del solicitante fue alterada.*

  ![Captura del token JWT en consola mediante -Dsecurevault.debug=true](Evidencias/Prueba3-CapturaToken.png)
  *Figura 10. Obtención del token JWT de sesión en la consola del cliente con `-Dsecurevault.debug=true`.*

  ![Alteración de 1 carácter en el payload del JWT con ClienteMalicioso](Evidencias/Prueba3-AlteracionToken.png)
  *Figura 11. Manipulación de un carácter en el payload del JWT mediante `ClienteMalicioso`.*

  ![Respuesta 401 del servidor rechazando el token manipulado](Evidencias/Prueba3-RespuestaServer.png)
  *Figura 12. Respuesta `401` del servidor rechazando el token manipulado (`Token inválido o revocado`).*

  ![Registro del incidente de integridad en bitacora_seguridad](Evidencias/Prueba3-LogBitacora.png)
  *Figura 13. Registro de los incidentes de integridad de firma y token inválido en `bitacora_seguridad`.*
