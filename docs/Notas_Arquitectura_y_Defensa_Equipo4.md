# Notas de Arquitectura, Seguridad y Defensa — SecureVault (Equipo 4)

Documento interno del **Equipo 4** con el resumen de requisitos, decisiones de diseño de nuestra arquitectura y puntos clave para la presentación y defensa del proyecto.

---

## 1. Alcance y Reglas que Definimos para el Sistema

1. **Arquitectura de 4 capas aisladas:** Cliente JavaFX $\rightarrow$ Proxy/Firewall $\rightarrow$ Servidor Central $\rightarrow$ MySQL. El cliente nunca se conecta directamente al servidor central ni a la base de datos.
2. **Un solo cliente JavaFX:** Al autenticarse, la aplicación identifica el rol del usuario (`OPERADOR`, `AUTORIZADOR` o `AUDITOR`) y lo dirige automáticamente a su módulo.
3. **Un proyecto servidor con Proxy + Core:** Nuestra clase principal `SecureVaultServidor` arranca tanto el núcleo (`ServidorMain` en `:5006`) como el proxy (`ProxyMain` en `:5005`), permitiéndonos probar el Cliente en una máquina y Servidor+Proxy+MySQL en otra.
4. **Distribución de llaves en `.properties`:**
   - En el **Servidor** concentramos todas las llaves públicas de los usuarios (`servidor.properties` y `usuarios.llave_publica`) junto con su propio par RSA.
   - En cada **Cliente** guardamos únicamente su propia llave privada y la llave pública del servidor en `cliente.properties`.
5. **Documentos y Firma del Operador:**
   - El operador puede adjuntar entre **1 y 5 documentos** (`PDF`, `JPG`, `PNG`) como respaldo de negocio.
   - **Firmamos el proceso (los datos canónicos de la orden), no los documentos.**
6. **Autorizador / Supervisor:**
   - Puede abrir y revisar los documentos adjuntos antes de decidir.
   - Aprueba o rechaza a su discreción; si intenta **aprobar**, el servidor verifica la integridad y autenticidad de la firma del solicitante, solicita MFA y exige la firma del autorizador.
7. **Auditor:**
   - Consulta la bitácora y al presionar **Validar** recorre **elemento por elemento** indicando individualmente si pasó (`VÁLIDO`) o no pasó (`NO VÁLIDO (TAMPERING)`), sin detenerse ni ejecutar acciones correctivas.
8. **Base de datos sin `root`:** Usamos una cuenta dedicada de menor privilegio (`sv_app`).

---

## 2. Decisiones Técnicas y Controles de Seguridad

### A) Comunicación Cliente $\leftrightarrow$ Proxy $\leftrightarrow$ Servidor
- **Cifrado Híbrido (`CifradoHibridoUtil` / `GestorLlaves`):**
  - *Cómo funciona:* En cada petición generamos una llave simétrica **AES-256** aleatoria y un **IV de 16 bytes**, ciframos el JSON con `AES/CBC/PKCS5Padding` y ciframos esa llave AES con `RSA/ECB/PKCS1Padding` usando la llave pública del servidor. Además enviamos una `claveRespuestaAes` efímera para que la respuesta del servidor también viaje cifrada.
  - *Por qué lo diseñamos así:* RSA por sí solo tiene límite de tamaño y no podría cifrar órdenes con hasta 5 documentos adjuntos, además de ser más costoso; AES cifra volúmenes grandes con rapidez y RSA protege la llave de sesión en cada envío. Con esto garantizamos confidencialidad en ambos sentidos ante *sniffing*.
- **Autenticación M2M Proxy $\leftrightarrow$ Servidor (`ProxyMain` + `ServidorMain`):**
  - *Cómo funciona:* El Proxy lee su secreto `PSK` de la variable de entorno `SECUREVAULT_PROXY_PSK` (o respaldo en `proxy.properties`), firma el sobre JSON con `HmacSHA256` y lo envía con su `accessKeyId`. Nuestro `ServidorMain` rechaza cualquier conexión que no traiga un HMAC válido.
  - *Por qué lo diseñamos así:* Bajo Confianza Cero, el Servidor Central no confía implícitamente en una conexión por estar en la red local; exige verificación criptográfica M2M en cada mensaje.
- **Mitigación Anti-DoS en el Proxy (`ProxyMain`):**
  - *Cómo funciona:* Aplicamos *Rate Limiting* (límite de peticiones por segundo por IP) y lectura acotada con `maxBufferBytes` (10 MB).
  - *Por qué lo diseñamos así:* Evitamos saturación por inundación de conexiones o tramas sobredimensionadas que busquen agotar la memoria de la JVM.

### B) Autenticación, Sesiones y Protección en Memoria
- **Contraseñas con PBKDF2 (`HashPassword`):**
  - *Cómo funciona:* Usamos `PBKDF2WithHmacSHA256` con 120,000 iteraciones, `salt` aleatorio de 16 bytes por usuario y comparación en tiempo constante (`MessageDigest.isEqual`).
  - *Por qué lo diseñamos así:* Protege contra ataques de diccionario, tablas arcoíris y ataques de temporización.
- **Read-Once Objects (`ReadOnceUtil` / `GestorLlaves`):**
  - *Cómo funciona:* Manejamos contraseñas, llaves en bytes y credenciales SMTP en `char[]` / `byte[]` y los sobreescribimos con ceros (`Arrays.fill`) inmediatamente después de usarlos.
  - *Por qué lo diseñamos así:* En Java, los `String` son inmutables y permanecen en el *heap* hasta la recolección de basura, lo que los expone en volcados de memoria.
- **MFA Temporal (`GestorMFA` + `EmailService`):**
  - *Cómo funciona:* Generamos códigos aleatorios de 6 dígitos con vigencia de 2 minutos. Soportamos envío por correo SMTP (leyendo credenciales de variables de entorno `SECUREVAULT_SMTP_*` o `servidor.properties`) y dejamos salida en consola como respaldo para pruebas en LAN sin internet.
  - *Por qué lo diseñamos así:* Reforzamos tanto el inicio de sesión como la operación crítica de aprobación de órdenes.
- **Tokens JWT con Revocación (`GestorTokens`):**
  - *Cómo funciona:* Emitimos tokens `[Header].[Payload].[Signature]` firmados con `HmacSHA256`, expiración (`exp`) y `jti` único. Al cerrar sesión (`LOGOUT`), guardamos el `SHA-256` del token en `tokens_revocados`.
  - *Por qué lo diseñamos así:* Como un JWT sin estado no caduca al instante al cerrar sesión, `tokens_revocados` nos permite invalidarlo de inmediato.

### C) Lógica de Negocio, Integridad y Base de Datos
- **Primitivas de Dominio Inmutables (`MontoPositivo`, `TextoSeguro`, `ListaDocumentos`):**
  - *Cómo funcionan:* Validan formato, rangos y extensiones permitidas antes de ejecutar cualquier lógica o consulta.
  - *Por qué las diseñamos así:* Impiden que entren datos malformados o payloads inválidos al núcleo del servidor.
- **Cifrado en Reposo (AES) + `PreparedStatement`:**
  - *Cómo funciona:* Ciframos `monto`, `beneficiario` y `descripcion` con AES-256 antes de persistir en `ordenes`, y parametrizamos todas las consultas con `PreparedStatement`.
  - *Por qué lo diseñamos así:* Neutralizamos inyección SQL (OWASP A03) y protegemos los datos sensibles en disco (OWASP A02).
- **Usuario MySQL de Menor Privilegio (`sv_app`):**
  - *Cómo funciona:* Tiene `SELECT, INSERT, UPDATE` en tablas operativas y **únicamente `SELECT, INSERT`** en `bitacora_seguridad` (sin `UPDATE` ni `DELETE`).
  - *Por qué lo diseñamos así:* Si alguien comprometiera las credenciales de la app, no podría alterar ni borrar la bitácora desde esa conexión.
- **Bitácora Encadenada SHA-256 (`BitacoraDAO` + `FXMLAuditorController`):**
  - *Cómo funciona:* Cada registro almacena `hash_anterior` y `hash_registro = SHA256(hash_anterior|fecha|id_usuario|accion|detalle)`. En el módulo Auditor validamos fila por fila recalculando la cadena.
  - *Por qué lo diseñamos así:* Cualquier modificación directa en MySQL rompe el hash de la fila alterada y su encadenamiento con las siguientes.

---

## 3. Respuestas Preparadas para la Defensa

1. **¿Por qué el Cliente no se conecta directo a MySQL o al Servidor Central?**
   > Porque partimos de un entorno de red hostil (Confianza Cero). Nuestro Proxy oculta la IP y puerto del backend y de MySQL, filtra tráfico con Rate Limiting y tamaño máximo de trama, y autentica cada reenvío hacia el Core con `HmacSHA256`.
2. **¿Por qué firmamos el proceso de la orden y no los documentos adjuntos?**
   > Porque los documentos (1 a 5 archivos) son respaldo de negocio, mientras que el compromiso financiero crítico está en los datos de la orden (`idSolicitante|monto|beneficiario|descripcion`), los cuales firmamos con `SHA256withRSA`.
3. **¿Qué ocurre si alguien modifica un registro directamente en MySQL?**
   > Aunque `sv_app` no tiene permisos de `UPDATE` ni `DELETE` en `bitacora_seguridad`, si alguien con privilegios administrativos altera un registro, al presionar **Validar** en el módulo Auditor detectamos la ruptura de la cadena `SHA-256` elemento por elemento y marcamos las filas afectadas como `NO VÁLIDO (TAMPERING)`.
4. **¿Qué ocurre si alteran los datos de una orden en MySQL y el Supervisor intenta aprobarla?**
   > Al aprobar, nuestro servidor verifica la firma `SHA256withRSA` del solicitante contra los datos descifrados de la orden. Al no coincidir, rechaza la aprobación (`403`) y registra `FIRMA_SOLICITANTE_ALTERADA` en bitácora.
5. **¿Cómo evitamos que un Operador apruebe su propia solicitud?**
   > Validamos el rol (`AUTORIZADOR`) desde el JWT verificado y comprobamos explícitamente que `orden.idSolicitante != uid`. Si coinciden, rechazamos con `403` y registramos `SEGREGACION_VIOLADA`.
6. **¿Por qué usamos `char[]` y `byte[]` en lugar de `String` para secretos?**
   > Para cumplir con el patrón *Read-Once Objects*: los `String` permanecen en el *heap* hasta que actúa el GC, mientras que `char[]` y `byte[]` los limpiamos inmediatamente con `Arrays.fill` en bloques `finally`.
