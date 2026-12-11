# Notas de Arquitectura, Seguridad y Defensa — SecureVault (Equipo 4)

Resumen técnico de los requisitos, decisiones de diseño arquitectónico y controles de seguridad implementados en **SecureVault**.

---

## 1. Alcance y Reglas del Sistema

1. **Arquitectura de 4 capas aisladas:** Cliente JavaFX (`SecureVault-Cliente`) $\rightarrow$ Proxy/Firewall (`SecureVault-Proxy`) $\rightarrow$ Servidor Central (`SecureVault-Servidor`) $\rightarrow$ Base de Datos MySQL. El cliente no se conecta directamente al servidor central ni a la base de datos.
2. **Un solo cliente JavaFX:** Al autenticarse, la aplicación identifica el rol del usuario (`OPERADOR`, `AUTORIZADOR` o `AUDITOR`) y carga el módulo correspondiente.
3. **Separación de procesos en el backend:** `SecureVault-Proxy` (`:5005`, dependencia mínima a Gson) y `SecureVault-Servidor` (`127.0.0.1:5006`, acceso a MySQL y llaves) operan como proyectos y procesos independientes, ocultando el puerto del Core frente a la red externa.
4. **Distribución de llaves:**
   - El **Servidor** consulta las llaves públicas de usuarios desde MySQL (`usuarios.llave_publica`, con respaldo opcional en `servidor.properties`) y resguarda su propio par RSA.
   - Cada **Cliente** conserva únicamente su llave privada y la llave pública del servidor en `cliente.properties`.
5. **Documentos y Firma del Operador:**
   - El operador adjunta entre **1 y 5 documentos** (`PDF`, `JPG`, `PNG`) validados por nombre, tamaño y firma binaria (*magic bytes*).
   - **Se firma el proceso (datos canónicos de la orden), no los documentos.**
6. **Autorizador / Supervisor:**
   - Puede abrir y revisar los documentos adjuntos antes de resolver.
   - Tanto al **aprobar** como al **rechazar**, el sistema exige validación MFA con teclado virtual, verifica la integridad de la firma del solicitante y solicita la firma digital del autorizador. Ante alteración detectada, la orden permanece bloqueada en `PENDIENTE` como evidencia forense.
7. **Auditor:**
   - Consulta la bitácora y al presionar **Validar** recorre la cadena completa elemento por elemento indicando si cada registro es `VÁLIDO`, `NO VÁLIDO (TAMPERING)` (registro alterado o enlace roto) o `NO VÁLIDO (CADENA ROTA)` (registros posteriores invalidados por ruptura previa), sin ejecutar acciones correctivas.
8. **Base de datos sin `root`:** La conexión JDBC utiliza la cuenta dedicada de menor privilegio `sv_app`.

---

## 2. Controles de Seguridad Implementados

### A) Comunicación Cliente $\leftrightarrow$ Proxy $\leftrightarrow$ Servidor
- **Cifrado Híbrido (`CifradoHibridoUtil` / `GestorLlaves`):** En cada petición se genera una llave simétrica **AES-256** y un **IV de 16 bytes** para cifrar el JSON con `AES/CBC/PKCS5Padding`, protegiendo la llave AES con `RSA/ECB/PKCS1Padding` y la llave pública del servidor. Cada petición incluye `claveRespuestaAes` para cifrar la respuesta de retorno; `ConexionProxy` rechaza respuestas exitosas sin cifrar.
- **Autenticación M2M y Anti-Replay (`ProxyMain` + `ServidorMain` + `AntiReplayCache`):** El Proxy lee `SECUREVAULT_PROXY_PSK`, firma `accessKeyId|timestamp|nonce|sobreJson` con `HmacSHA256` mediante `HmacUtil` y envía el paquete. El Servidor Central rechaza paquetes sin HMAC válido y verifica `timestamp` ($\pm 60$ s) y unicidad de `nonce` tanto en el canal M2M como en el `SobreHibrido`.
- **Mitigación Anti-DoS (`ProxyMain` + `ServidorMain`):** *Rate Limiting* por IP, lectura acotada (`maxBufferBytes` de 10 MB en Proxy y 12 MB en Core) y timeouts de lectura TCP (`setSoTimeout`).

### B) Autenticación, Sesiones y Protección en Memoria
- **Contraseñas con PBKDF2 (`HashPassword`):** `PBKDF2WithHmacSHA256` con 120,000 iteraciones, `salt` aleatorio de 16 bytes y comparación en tiempo constante (`MessageDigest.isEqual`).
- **Read-Once Objects (`ReadOnceUtil` / `GestorLlaves` / `TecladoVirtual`):** Contraseñas, códigos MFA y llaves temporales en `char[]` / `byte[]` sobreescritos con ceros (`Arrays.fill`) tras su uso.
- **MFA Temporal (`GestorMFA` + `EmailService`):** Códigos de 6 dígitos con vigencia de 2 minutos y límite de 5 intentos fallidos. Soporta envío por SMTP (`SECUREVAULT_SMTP_*`) omitiendo correos destinatarios en consola, y controla la impresión de prueba en consola mediante `mfa.mostrarEnConsola`.
- **Tokens JWT con Revocación (`GestorTokens` + `DespachadorPeticiones`):** Tokens `[Header].[Payload].[Signature]` firmados con `HmacSHA256`, validación estricta de cabecera (`alg: HS256`, `typ: JWT`), expiración (`exp`), `jti` único, registro en `tokens_revocados` al cerrar sesión y asentamiento de `TOKEN_INVALIDO` en `bitacora_seguridad` ante cualquier token rechazado.
- **Manejo Uniforme de Errores (`AlertasUI` + `ServidorMain`):** El cliente presenta advertencias y errores en alertas modales sin truncamiento (`AlertasUI`), mientras el servidor responde errores `500` genéricos sin filtrar detalles internos.

### C) Lógica de Negocio, Integridad y Base de Datos
- **Primitivas de Dominio Inmutables (`MontoPositivo`, `TextoSeguro`, `ListaDocumentos`):** Validación estricta de rangos, formato con `BigDecimal`, nombres de archivo y *magic bytes*.
- **Cifrado en Reposo (AES) + `PreparedStatement`:** `monto`, `beneficiario` y `descripcion` se cifran con AES-256 antes de persistir en `ordenes`, con consultas parametrizadas en todos los DAOs.
- **Usuario MySQL de Menor Privilegio (`sv_app`):** `SELECT, INSERT, UPDATE` en tablas operativas y exclusivamente `SELECT, INSERT` en `bitacora_seguridad`.
- **Bitácora Encadenada SHA-256 (`BitacoraDAO` + `FXMLAuditorController`):** Cada registro almacena `hash_anterior` y `hash_registro = SHA256(hash_anterior|fecha|id_usuario|accion|detalle)` confirmado fuera de transacciones abiertas.

---

## 3. Puntos Clave de Defensa Técnica

1. **¿Por qué el Cliente no se conecta directo a MySQL o al Servidor Central?**
   > Bajo el modelo de Confianza Cero, el Proxy perimetral (`SecureVault-Proxy`) oculta la IP y puerto del Core (`127.0.0.1:5006`) y de MySQL, filtra tráfico con *Rate Limiting*, límite de trama y timeouts TCP, y autentica cada reenvío con `HmacSHA256` + Anti-Replay.
2. **¿Por qué se firma el proceso de la orden y no los documentos adjuntos?**
   > Los documentos (1 a 5 archivos validados por *magic bytes*) actúan como respaldo documental, mientras que la obligación financiera crítica reside en `idSolicitante|monto|beneficiario|descripcion`, firmada con `SHA256withRSA`.
3. **¿Qué ocurre si se altera o elimina un registro directamente en MySQL?**
   > Aunque `sv_app` carece de `UPDATE` y `DELETE` sobre `bitacora_seguridad`, cualquier modificación o borrado manual rompe el encadenamiento `SHA-256` o la secuencia de IDs, marcando el registro afectado como `NO VÁLIDO (TAMPERING)` y los registros posteriores como `NO VÁLIDO (CADENA ROTA)` en `FXMLAuditorController`.
4. **¿Qué ocurre si alteran los datos o la firma de una orden en MySQL?**
   > Al intentar aprobar o rechazar, el Servidor Central detecta la falla de descifrado o de firma `SHA256withRSA`, rechaza la operación (`403`), registra la alerta en `bitacora_seguridad` y mantiene la orden en `PENDIENTE` como evidencia forense.
5. **¿Cómo se impide que un Operador apruebe su propia solicitud o que un Auditor liste órdenes?**
   > El Servidor Central valida el rol desde el JWT verificado (`LISTAR_ORDENES` restringido a `OPERADOR`/`AUTORIZADOR`; `RESOLVER_ORDEN` restringido a `AUTORIZADOR`) y verifica `orden.idSolicitante != uid`.
