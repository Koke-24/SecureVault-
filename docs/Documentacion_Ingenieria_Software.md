# Documentación de Ingeniería de Software — **SECUREVAULT** (Equipo 4)

## 1. Diagrama de Casos de Uso

```mermaid
%%{init: {'flowchart': {'curve': 'linear'}}}%%
flowchart LR
    OP["«actor» OPERADOR"]
    AU["«actor» AUTORIZADOR"]
    AD["«actor» AUDITOR"]

    subgraph SECUREVAULT["SECUREVAULT"]
        CU1(["CU-01: Iniciar Sesión"])
        CU2(["CU-02: Registrar Orden Financiera"])
        CU3(["CU-03: Consultar Órdenes"])
        CU4(["CU-04: Consultar Documentos"])
        CU5(["CU-05: Evaluar Orden Financiera"])
        CU6(["CU-06: Auditar Bitácora"])
        CU7(["CU-07: Cerrar Sesión"])
    end

    OP --- CU1
    OP --- CU2
    OP --- CU3
    OP --- CU7

    AU --- CU1
    AU --- CU3
    AU --- CU4
    AU --- CU5
    AU --- CU7

    AD --- CU1
    AD --- CU6
    AD --- CU7
```

---

## 2. Descripción Detallada de Casos de Uso

### CU-01: Iniciar Sesión
- **Actores:** **OPERADOR**, **AUTORIZADOR**, **AUDITOR**.
- **Propósito:** Permitir al **USUARIO** autenticar su identidad mediante credenciales y un código MFA recibido por correo antes de acceder a su módulo correspondiente en **SECUREVAULT**.
- **Precondiciones:** El **USUARIO** está registrado y activo en **SECUREVAULT (base de datos)**.
- **Postcondiciones:** Existe una sesión activa con un token válido y su rol asignado, el registro del acceso en la bitácora y la pantalla del rol en ejecución en **SECUREVAULT (cliente)**.
- **Flujo Normal:**
  1. En la pantalla **GUI-Autenticación**, el **USUARIO** ingresa su nombre de usuario y contraseña y presiona **Iniciar Sesión**.
  2. **SECUREVAULT (cliente)** valida el formato de usuario y contraseña, limpia la contraseña de la memoria temporal y envía las credenciales cifradas. *(EX-03)*
  3. **SECUREVAULT (base de datos)** entrega los datos registrados del **USUARIO** para su verificación.
  4. **SECUREVAULT (servidor)** valida las credenciales, genera un código MFA temporal de 6 dígitos, lo envía al correo registrado del **USUARIO** y registra `MFA_SOLICITADO` en la bitácora. *(EX-01)*
  5. **SECUREVAULT (cliente)** habilita el panel de verificación MFA en la pantalla **GUI-Autenticación**.
  6. En la pantalla **GUI-Autenticación**, el **USUARIO** ingresa el código MFA de 6 dígitos recibido en su correo mediante el teclado virtual y presiona **Verificar MFA**. *(EX-03)*
  7. **SECUREVAULT (cliente)** envía el código MFA cifrado.
  8. **SECUREVAULT (servidor)** valida el código MFA, restablece los intentos fallidos a cero, genera el token de sesión y registra `LOGIN_EXITOSO` en la bitácora. *(EX-02)*
  9. **SECUREVAULT (cliente)** recibe el token y abre la pantalla correspondiente al rol (**GUI-Operador**, **GUI-Autorizador** o **GUI-Auditor**).
- **Flujos de Excepción:**
  - **EX-01 (Credenciales inválidas o cuenta bloqueada):**
    1. **SECUREVAULT (servidor)** detecta que el **USUARIO** no existe, está inactivo o la contraseña no coincide.
    2. **SECUREVAULT (servidor)** incrementa `intentos_fallidos` (si el **USUARIO** existe) y registra `LOGIN_FALLIDO` o `CUENTA_BLOQUEADA` (al llegar a 5 intentos) en la bitácora.
    3. **SECUREVAULT (cliente)** muestra el mensaje de rechazo en la pantalla **GUI-Autenticación**.
  - **EX-02 (Código MFA inválido o expirado):**
    1. **SECUREVAULT (servidor)** detecta que el código MFA es incorrecto o superó su vigencia de 2 minutos.
    2. **SECUREVAULT (servidor)** registra `MFA_FALLIDO` en la bitácora.
    3. **SECUREVAULT (cliente)** muestra el mensaje de rechazo en la pantalla **GUI-Autenticación**.
  - **EX-03 (Error de formato o de conexión):**
    1. El usuario, la contraseña o el código MFA no cumplen las reglas de formato, o falla la comunicación de red.
    2. **SECUREVAULT (cliente)** detiene el envío y muestra el mensaje de error en la pantalla **GUI-Autenticación**.

---

### CU-02: Registrar Orden Financiera
- **Actor:** **OPERADOR**.
- **Propósito:** Permitir al **OPERADOR** registrar una orden financiera respaldada por documentos y firmada digitalmente para garantizar no repudio en **SECUREVAULT**.
- **Precondiciones:** El **OPERADOR** inició sesión con rol `OPERADOR` y cuenta con su llave privada local en **SECUREVAULT (cliente)**.
- **Postcondiciones:** Existe la orden financiera registrada en estado `PENDIENTE` con sus datos sensibles cifrados, sus 1 a 5 documentos almacenados en **SECUREVAULT (base de datos)** y el evento `CREAR_ORDEN` en la bitácora.
- **Flujo Normal:**
  1. En la pantalla **GUI-Operador**, el **OPERADOR** ingresa el monto, el beneficiario y la descripción de la orden.
  2. El **OPERADOR** presiona **Adjuntar Documento (1 a 5)** y selecciona entre 1 y 5 archivos permitidos (`PDF`, `JPG`, `JPEG`, `PNG`) de máximo 2 MB cada uno. *(FA-01, EX-01)*
  3. El **OPERADOR** presiona **Firmar Proceso y Enviar Orden**.
  4. **SECUREVAULT (cliente)** valida los campos, firma digitalmente los datos de la orden (el proceso, no los documentos) con la llave privada del **OPERADOR** y envía la petición cifrada junto con el token de sesión. *(EX-01)*
  5. **SECUREVAULT (servidor)** valida el token, el rol `OPERADOR`, los datos de negocio, los documentos y la firma digital del **OPERADOR**, y cifra los campos sensibles. *(EX-01, EX-02, EX-03)*
  6. **SECUREVAULT (base de datos)** almacena la orden, sus documentos adjuntos y el registro `CREAR_ORDEN` en la bitácora.
  7. **SECUREVAULT (cliente)** recibe la confirmación y actualiza la tabla de órdenes en **GUI-Operador**.
- **Flujos Alternos:**
  - **FA-01 (Limpiar documentos adjuntos):**
    1. El **OPERADOR** presiona **Limpiar Docs** en la pantalla **GUI-Operador**.
    2. **SECUREVAULT (cliente)** vacía la lista de documentos adjuntos para permitir seleccionar nuevos archivos.
- **Flujos de Excepción:**
  - **EX-01 (Datos o documentos inválidos):**
    1. El monto no es positivo, faltan campos, hay caracteres no permitidos, o los documentos incumplen la cantidad (1 a 5), extensión o tamaño (2 MB).
    2. **SECUREVAULT** rechaza la solicitud.
    3. **SECUREVAULT (cliente)** muestra el mensaje de error en la pantalla **GUI-Operador**.
  - **EX-02 (Firma digital del solicitante inválida):**
    1. **SECUREVAULT (servidor)** verifica que la firma digital no corresponde a la llave pública del **OPERADOR**.
    2. **SECUREVAULT (servidor)** registra `FIRMA_INVALIDA` en la bitácora y rechaza la orden.
    3. **SECUREVAULT (cliente)** muestra el mensaje de rechazo en la pantalla **GUI-Operador**.
  - **EX-03 (Sesión inválida, expirada o revocada):**
    1. **SECUREVAULT (servidor)** detecta que el token es inválido, expiró o fue revocado y rechaza la operación.
    2. **SECUREVAULT (cliente)** muestra el error en la pantalla **GUI-Operador**.

---

### CU-03: Consultar Órdenes
- **Actores:** **OPERADOR**, **AUTORIZADOR**.
- **Propósito:** Permitir al **USUARIO** visualizar las órdenes financieras registradas en **SECUREVAULT** de acuerdo con los permisos de su rol.
- **Precondiciones:** El **USUARIO** tiene una sesión activa válida con rol `OPERADOR` o `AUTORIZADOR`.
- **Postcondiciones:** Existe en pantalla el listado de órdenes descifradas autorizadas para el rol (`OPERADOR`: solo propias; `AUTORIZADOR`: todas).
- **Flujo Normal:**
  1. Al abrir la pantalla **GUI-Operador** o **GUI-Autorizador**, o al presionar **Actualizar Mis Órdenes** / **Actualizar Órdenes**, **SECUREVAULT (cliente)** solicita el listado enviando el token de sesión.
  2. **SECUREVAULT (servidor)** valida el token y solicita las órdenes correspondientes al rol del **USUARIO**. *(EX-01)*
  3. **SECUREVAULT (base de datos)** devuelve los registros de órdenes encontrados.
  4. **SECUREVAULT (servidor)** descifra los campos sensibles y retorna el listado.
  5. **SECUREVAULT (cliente)** carga los registros en la tabla de órdenes de **GUI-Operador** o **GUI-Autorizador**. *(FA-01)*
- **Flujos Alternos:**
  - **FA-01 (Visualizar detalle de orden en tabla):**
    1. En la pantalla **GUI-Autorizador**, el **AUTORIZADOR** selecciona una orden de la tabla.
    2. **SECUREVAULT (cliente)** carga los campos de la orden seleccionada en la tabla **Detalle de la Orden**.
- **Flujos de Excepción:**
  - **EX-01 (Sesión inválida, expirada o revocada):**
    1. **SECUREVAULT (servidor)** detecta que el token es inválido, expiró o fue revocado y deniega la consulta.
    2. **SECUREVAULT (cliente)** muestra el mensaje de error en pantalla.

---

### CU-04: Consultar Documentos
- **Actor:** **AUTORIZADOR**.
- **Propósito:** Permitir al **AUTORIZADOR** recuperar y abrir los documentos de respaldo adjuntos a una orden seleccionada en **SECUREVAULT**.
- **Precondiciones:** El **AUTORIZADOR** tiene sesión activa y seleccionó una orden existente en la pantalla **GUI-Autorizador**.
- **Postcondiciones:** Existe el listado de documentos de respaldo de la orden en **GUI-Autorizador** y el archivo temporal abierto del documento seleccionado.
- **Flujo Normal:**
  1. En la pantalla **GUI-Autorizador**, el **AUTORIZADOR** selecciona una orden de la tabla.
  2. **SECUREVAULT (cliente)** solicita los documentos de esa orden enviando el token de sesión.
  3. **SECUREVAULT (servidor)** valida el token y los permisos del rol. *(EX-01)*
  4. **SECUREVAULT (base de datos)** entrega los documentos asociados a la orden.
  5. **SECUREVAULT (cliente)** muestra los archivos recibidos en **Documentos de Respaldo**.
  6. El **AUTORIZADOR** selecciona un archivo de la lista y presiona **Abrir Documento Seleccionado**. *(EX-02)*
  7. **SECUREVAULT (cliente)** decodifica el archivo, crea un archivo temporal y lo abre con el visor predeterminado del sistema operativo. *(FA-01)*
- **Flujos Alternos:**
  - **FA-01 (Apertura de escritorio no soportada):**
    1. **SECUREVAULT (cliente)** detecta que el entorno no soporta apertura automática de escritorio.
    2. **SECUREVAULT (cliente)** muestra en la etiqueta de estado la ruta donde se guardó el archivo temporal.
- **Flujos de Excepción:**
  - **EX-01 (Acceso no autorizado u orden inexistente):**
    1. **SECUREVAULT (servidor)** detecta que la orden no existe o el rol no tiene permiso para consultarla y rechaza la petición.
    2. **SECUREVAULT (cliente)** muestra el mensaje de error en **GUI-Autorizador**.
  - **EX-02 (Sin documento seleccionado):**
    1. El **AUTORIZADOR** presiona **Abrir Documento Seleccionado** sin seleccionar un archivo de la lista.
    2. **SECUREVAULT (cliente)** muestra un aviso en la pantalla **GUI-Autorizador** solicitando seleccionar un documento.

---

### CU-05: Evaluar Orden Financiera
- **Actor:** **AUTORIZADOR**.
- **Propósito:** Permitir al **AUTORIZADOR** aprobar o rechazar una orden pendiente mediante verificación MFA por correo y firma digital en **SECUREVAULT**.
- **Precondiciones:** El **AUTORIZADOR** tiene sesión activa, seleccionó una orden en estado `PENDIENTE` en **GUI-Autorizador** y no es el solicitante de la orden.
- **Postcondiciones:** Existe la orden actualizada con estado `APROBADA` o `RECHAZADA`, el identificador, firma digital y fecha de resolución del **AUTORIZADOR**, y el registro correspondiente en la bitácora.
- **Flujo Normal:**
  1. En la pantalla **GUI-Autorizador**, el **AUTORIZADOR** selecciona una orden pendiente y presiona **Aprobar Orden (MFA + Firma)**. *(FA-01)*
  2. **SECUREVAULT (cliente)** solicita un código MFA de autorización.
  3. **SECUREVAULT (servidor)** genera el código MFA, lo envía al correo registrado del **AUTORIZADOR** y registra `MFA_AUTORIZACION` en la bitácora. *(EX-05)*
  4. **SECUREVAULT (cliente)** muestra el diálogo modal con el teclado virtual en **GUI-Autorizador**, donde el **AUTORIZADOR** ingresa el código MFA de 6 dígitos recibido en su correo y confirma. *(FA-02)*
  5. **SECUREVAULT (cliente)** valida el formato del código MFA, firma digitalmente la decisión con la llave privada del **AUTORIZADOR**, limpia el arreglo del código MFA de memoria y envía la resolución.
  6. **SECUREVAULT (servidor)** valida el token, el rol `AUTORIZADOR`, la segregación de funciones, el estado `PENDIENTE`, el código MFA, la integridad y autenticidad de la firma del solicitante y la firma del **AUTORIZADOR**. *(EX-01, EX-02, EX-03, EX-04, EX-05)*
  7. **SECUREVAULT (base de datos)** actualiza la orden a `APROBADA` y almacena el evento `ORDEN_APROBADA` en la bitácora.
  8. **SECUREVAULT (cliente)** recibe la confirmación y refresca la tabla en **GUI-Autorizador**.
- **Flujos Alternos:**
  - **FA-01 (Rechazar orden):**
    1. El **AUTORIZADOR** presiona **Rechazar Orden (Firma)** en la pantalla **GUI-Autorizador**.
    2. Se ejecutan los pasos 2 a 6 del flujo normal firmando la decisión `RECHAZADA`.
    3. **SECUREVAULT (base de datos)** actualiza la orden a `RECHAZADA` y registra `ORDEN_RECHAZADA` en la bitácora.
    4. **SECUREVAULT (cliente)** refresca la tabla en **GUI-Autorizador**.
  - **FA-02 (Cancelación del diálogo MFA):**
    1. El **AUTORIZADOR** cancela o cierra el diálogo del teclado virtual sin confirmar.
    2. **SECUREVAULT (cliente)** aborta la operación sin enviar cambios.
- **Flujos de Excepción:**
  - **EX-01 (Intento de autoaprobación o autorechazo):**
    1. **SECUREVAULT (servidor)** detecta que el **AUTORIZADOR** coincide con el solicitante de la orden.
    2. **SECUREVAULT (servidor)** registra `SEGREGACION_VIOLADA` en la bitácora y rechaza la petición.
    3. **SECUREVAULT (cliente)** muestra el mensaje de rechazo en la pantalla **GUI-Autorizador**.
  - **EX-02 (Orden ya resuelta o inexistente):**
    1. **SECUREVAULT (servidor)** detecta que la orden no existe o ya no está en estado `PENDIENTE` y rechaza la operación.
    2. **SECUREVAULT (cliente)** muestra el error en la pantalla **GUI-Autorizador**.
  - **EX-03 (Código MFA inválido o expirado):**
    1. **SECUREVAULT (servidor)** detecta que el código MFA es incorrecto o expiró.
    2. **SECUREVAULT (servidor)** registra `MFA_AUTORIZACION_FALLIDO` en la bitácora y rechaza la resolución.
    3. **SECUREVAULT (cliente)** muestra el mensaje de error en la pantalla **GUI-Autorizador**.
  - **EX-04 (Firma del solicitante o del autorizador alterada):**
    1. **SECUREVAULT (servidor)** detecta que la firma del solicitante o del **AUTORIZADOR** no coincide con los datos de la orden.
    2. **SECUREVAULT (servidor)** registra `FIRMA_SOLICITANTE_ALTERADA` o `FIRMA_AUTORIZADOR_INVALIDA` en la bitácora y conserva la orden en estado `PENDIENTE`.
    3. **SECUREVAULT (cliente)** muestra la alerta de seguridad en la pantalla **GUI-Autorizador**.
  - **EX-05 (Sesión inválida, expirada o revocada):**
    1. **SECUREVAULT (servidor)** detecta que el token es inválido, expiró o fue revocado y deniega la operación.
    2. **SECUREVAULT (cliente)** muestra el error en la pantalla **GUI-Autorizador**.

---

### CU-06: Auditar Bitácora
- **Actor:** **AUDITOR**.
- **Propósito:** Permitir al **AUDITOR** consultar los registros de seguridad, filtrarlos por fecha y validar elemento por elemento su integridad criptográfica en **SECUREVAULT**.
- **Precondiciones:** El **AUDITOR** tiene una sesión activa válida con rol `AUDITOR`.
- **Postcondiciones:** Existe la evaluación individual de integridad (`VÁLIDO` o `NO VÁLIDO (TAMPERING)`) para cada registro mostrado en la tabla de **GUI-Auditor** y el resumen de totales en pantalla.
- **Flujo Normal:**
  1. Al ingresar a la pantalla **GUI-Auditor** o al presionar **Cargar Registros**, **SECUREVAULT (cliente)** solicita la bitácora enviando el token de sesión.
  2. **SECUREVAULT (servidor)** valida el token y el rol `AUDITOR`. *(EX-02)*
  3. **SECUREVAULT (base de datos)** entrega todos los registros ordenados de la bitácora y guarda el evento `CONSULTA_BITACORA`.
  4. **SECUREVAULT (cliente)** muestra los registros en la tabla de **GUI-Auditor**.
  5. El **AUDITOR** aplica opcionalmente un filtro por fecha en **Filtrar por fecha**. *(FA-01)*
  6. El **AUDITOR** presiona **Validar** en la pantalla **GUI-Auditor**. *(EX-02)*
  7. **SECUREVAULT (cliente)** recorre uno por uno los registros cargados en memoria desde el primer registro, verificando el enlace `hash_anterior` y recalculando el hash `SHA-256` de cada elemento. *(EX-01)*
  8. **SECUREVAULT (cliente)** marca cada fila visible como `VÁLIDO` y muestra el resumen de totales sobre los registros mostrados en la pantalla **GUI-Auditor**.
- **Flujos Alternos:**
  - **FA-01 (Filtrar por fecha y limpiar filtro):**
    1. El **AUDITOR** selecciona una fecha en el selector de **GUI-Auditor**.
    2. **SECUREVAULT (cliente)** filtra la tabla para mostrar únicamente los registros de esa fecha.
    3. Si el **AUDITOR** presiona **Limpiar Filtro**, **SECUREVAULT (cliente)** restablece la tabla mostrando todos los registros cargados.
- **Flujos de Excepción:**
  - **EX-01 (Alteración / Tampering detectada en registro):**
    1. **SECUREVAULT (cliente)** detecta que un registro no coincide con su `hash_registro` o rompe la cadena con su registro anterior.
    2. **SECUREVAULT (cliente)** marca esa fila como `NO VÁLIDO (TAMPERING)` y continúa validando los demás registros sin detenerse.
  - **EX-02 (Sesión inválida o sin registros cargados):**
    1. **SECUREVAULT (servidor)** rechaza la consulta si el token es inválido o el rol no es `AUDITOR`.
    2. **SECUREVAULT (cliente)** muestra el error en **GUI-Auditor** o avisa si no existen registros cargados para validar.

---

### CU-07: Cerrar Sesión
- **Actores:** **OPERADOR**, **AUTORIZADOR**, **AUDITOR**.
- **Propósito:** Permitir al **USUARIO** finalizar su sesión activa, revocar su token en **SECUREVAULT (servidor)** y regresar a la pantalla **GUI-Autenticación**.
- **Precondiciones:** El **USUARIO** se encuentra en la pantalla **GUI-Operador**, **GUI-Autorizador** o **GUI-Auditor**.
- **Postcondiciones:** Existe el registro del token revocado en `tokens_revocados` (cuando **SECUREVAULT (servidor)** respondió y el token era válido), el evento `LOGOUT` en la bitácora, la sesión local limpia y la pantalla **GUI-Autenticación** activa.
- **Flujo Normal:**
  1. El **USUARIO** presiona **Cerrar Sesión** en la esquina superior derecha de su pantalla actual.
  2. **SECUREVAULT (cliente)** envía la petición `LOGOUT` con su token de sesión. *(EX-01)*
  3. **SECUREVAULT (servidor)** valida el token. *(EX-01)*
  4. **SECUREVAULT (base de datos)** registra el hash `SHA-256` del token en `tokens_revocados` y guarda `LOGOUT` en la bitácora.
  5. **SECUREVAULT (cliente)** limpia los datos de la sesión local y redirige a la pantalla **GUI-Autenticación**.
- **Flujos de Excepción:**
  - **EX-01 (Error de comunicación o token ya inválido al notificar cierre):**
    1. Falla la conexión de red o el token ya expiró o fue rechazado.
    2. **SECUREVAULT (cliente)** registra el aviso internamente sin interrumpir al **USUARIO**.
    3. **SECUREVAULT (cliente)** limpia la sesión local y redirige a la pantalla **GUI-Autenticación**.

---

## 3. Diagramas de Secuencia (Uno por Cada Flujo)

### CU-01 — Flujo Normal: Iniciar Sesión
```mermaid
sequenceDiagram
    participant U as USUARIO
    participant C as SECUREVAULT (cliente)
    participant P as SECUREVAULT (proxy)
    participant S as SECUREVAULT (servidor)
    participant DB as SECUREVAULT (base de datos)

    U->>C: Ingresa usuario y contraseña en GUI-Autenticación, presiona Iniciar Sesión
    C->>C: Valida formato, limpia contraseña en memoria y cifra petición
    C->>P: Envía LOGIN cifrado
    P->>S: Reenvía paquete autenticado con HMAC
    S->>DB: Solicita datos del USUARIO
    DB-->>S: Entrega registro del USUARIO
    S->>S: Verifica PBKDF2, genera código MFA y envía por correo
    S->>DB: Registra MFA_SOLICITADO en bitácora
    S-->>P: Confirma MFA requerido
    P-->>C: Reenvía respuesta cifrada
    C-->>U: Habilita panel MFA en GUI-Autenticación
    U->>C: Ingresa código MFA recibido por correo con teclado virtual y presiona Verificar MFA
    C->>P: Envía VERIFICAR_MFA cifrado
    P->>S: Reenvía paquete autenticado con HMAC
    S->>S: Valida MFA y genera token de sesión
    S->>DB: Resetea intentos_fallidos y registra LOGIN_EXITOSO en bitácora
    S-->>P: Entrega token y rol
    P-->>C: Reenvía respuesta cifrada
    C-->>U: Abre GUI-Operador, GUI-Autorizador o GUI-Auditor
```

### CU-01 — EX-01: Credenciales Inválidas o Cuenta Bloqueada
```mermaid
sequenceDiagram
    participant U as USUARIO
    participant C as SECUREVAULT (cliente)
    participant P as SECUREVAULT (proxy)
    participant S as SECUREVAULT (servidor)
    participant DB as SECUREVAULT (base de datos)

    U->>C: Ingresa credenciales incorrectas en GUI-Autenticación
    C->>P: Envía LOGIN cifrado
    P->>S: Reenvía paquete autenticado con HMAC
    S->>DB: Consulta usuario
    DB-->>S: Devuelve resultado
    S->>S: Detecta usuario inactivo, inexistente o contraseña incorrecta
    S->>DB: Incrementa intentos_fallidos y registra LOGIN_FALLIDO / CUENTA_BLOQUEADA
    S-->>P: Rechaza acceso (401 / 403)
    P-->>C: Reenvía rechazo cifrado
    C-->>U: Muestra mensaje de rechazo en GUI-Autenticación
```

### CU-01 — EX-02: Código MFA Inválido o Expirado
```mermaid
sequenceDiagram
    participant U as USUARIO
    participant C as SECUREVAULT (cliente)
    participant P as SECUREVAULT (proxy)
    participant S as SECUREVAULT (servidor)
    participant DB as SECUREVAULT (base de datos)

    U->>C: Ingresa código MFA incorrecto o vencido en GUI-Autenticación
    C->>P: Envía VERIFICAR_MFA cifrado
    P->>S: Reenvía paquete autenticado con HMAC
    S->>S: Detecta código inválido o expirado
    S->>DB: Registra MFA_FALLIDO en bitácora
    S-->>P: Rechaza acceso (401)
    P-->>C: Reenvía rechazo cifrado
    C-->>U: Muestra mensaje de rechazo en GUI-Autenticación
```

### CU-01 — EX-03: Error de Formato o de Conexión
```mermaid
sequenceDiagram
    participant U as USUARIO
    participant C as SECUREVAULT (cliente)
    participant P as SECUREVAULT (proxy)

    U->>C: Ingresa datos inválidos o intenta conectar sin red en GUI-Autenticación
    C->>C: Valida formato o intenta enviar petición a SECUREVAULT (proxy)
    C-->>U: Detiene envío y muestra error en GUI-Autenticación
```

---

### CU-02 — Flujo Normal: Registrar Orden Financiera
```mermaid
sequenceDiagram
    participant OP as OPERADOR
    participant C as SECUREVAULT (cliente)
    participant P as SECUREVAULT (proxy)
    participant S as SECUREVAULT (servidor)
    participant DB as SECUREVAULT (base de datos)

    OP->>C: Captura monto, beneficiario y descripción en GUI-Operador
    OP->>C: Adjunta 1 a 5 documentos y presiona Firmar Proceso y Enviar Orden
    C->>C: Valida campos y firma datos de la orden (SHA256withRSA)
    C->>P: Envía CREAR_ORDEN cifrado con token
    P->>S: Reenvía paquete autenticado con HMAC
    S->>S: Valida token, rol OPERADOR, primitivas y firma del solicitante
    S->>S: Cifra monto, beneficiario y descripción con AES
    S->>DB: Inserta orden, documentos y CREAR_ORDEN en bitácora
    DB-->>S: Confirma transacción
    S-->>P: Confirma registro (200)
    P-->>C: Reenvía confirmación cifrada
    C-->>OP: Actualiza tabla de órdenes en GUI-Operador
```

### CU-02 — FA-01: Limpiar Documentos Adjuntos
```mermaid
sequenceDiagram
    participant OP as OPERADOR
    participant C as SECUREVAULT (cliente)

    OP->>C: Presiona Limpiar Docs en GUI-Operador
    C->>C: Vacía la lista de documentos adjuntos
    C-->>OP: Permite seleccionar nuevos documentos
```

### CU-02 — EX-01: Datos o Documentos Inválidos
```mermaid
sequenceDiagram
    participant OP as OPERADOR
    participant C as SECUREVAULT (cliente)
    participant P as SECUREVAULT (proxy)
    participant S as SECUREVAULT (servidor)

    OP->>C: Captura datos o documentos fuera de regla en GUI-Operador
    opt Petición enviada a SECUREVAULT (servidor)
        C->>P: Envía CREAR_ORDEN cifrado
        P->>S: Reenvía paquete autenticado con HMAC
        S-->>P: Rechaza por primitivas de dominio (400)
        P-->>C: Reenvía error
    end
    C-->>OP: Muestra mensaje de error en GUI-Operador
```

### CU-02 — EX-02: Firma Digital del Solicitante Inválida
```mermaid
sequenceDiagram
    participant OP as OPERADOR
    participant C as SECUREVAULT (cliente)
    participant P as SECUREVAULT (proxy)
    participant S as SECUREVAULT (servidor)
    participant DB as SECUREVAULT (base de datos)

    OP->>C: Envía orden desde GUI-Operador
    C->>P: Envía CREAR_ORDEN cifrado
    P->>S: Reenvía paquete autenticado con HMAC
    S->>S: Verifica firma RSA y detecta invalidez
    S->>DB: Registra FIRMA_INVALIDA en bitácora
    S-->>P: Rechaza orden (403)
    P-->>C: Reenvía rechazo
    C-->>OP: Muestra mensaje de rechazo en GUI-Operador
```

### CU-02 — EX-03: Sesión Inválida, Expirada o Revocada
```mermaid
sequenceDiagram
    participant OP as OPERADOR
    participant C as SECUREVAULT (cliente)
    participant P as SECUREVAULT (proxy)
    participant S as SECUREVAULT (servidor)

    OP->>C: Envía orden desde GUI-Operador
    C->>P: Envía CREAR_ORDEN cifrado con token
    P->>S: Reenvía paquete autenticado con HMAC
    S->>S: Detecta token inválido, expirado o revocado
    S-->>P: Rechaza operación (401)
    P-->>C: Reenvía rechazo
    C-->>OP: Muestra error en GUI-Operador
```

---

### CU-03 — Flujo Normal: Consultar Órdenes
```mermaid
sequenceDiagram
    participant U as OPERADOR / AUTORIZADOR
    participant C as SECUREVAULT (cliente)
    participant P as SECUREVAULT (proxy)
    participant S as SECUREVAULT (servidor)
    participant DB as SECUREVAULT (base de datos)

    U->>C: Abre GUI-Operador / GUI-Autorizador o presiona Actualizar
    C->>P: Envía LISTAR_ORDENES cifrado con token
    P->>S: Reenvía paquete autenticado con HMAC
    S->>S: Valida token y rol
    S->>DB: Consulta órdenes según rol
    DB-->>S: Devuelve registros cifrados
    S->>S: Descifra campos sensibles con AES
    S-->>P: Retorna listado descifrado
    P-->>C: Reenvía listado cifrado
    C-->>U: Carga órdenes en la tabla de la pantalla actual
```

### CU-03 — FA-01: Visualizar Detalle de Orden en Tabla
```mermaid
sequenceDiagram
    participant AU as AUTORIZADOR
    participant C as SECUREVAULT (cliente)

    AU->>C: Selecciona una orden en la tabla de GUI-Autorizador
    C->>C: Carga los campos de la orden seleccionada en Detalle de la Orden
    C-->>AU: Muestra el detalle en tabla
```

### CU-03 — EX-01: Sesión Inválida, Expirada o Revocada
```mermaid
sequenceDiagram
    participant U as OPERADOR / AUTORIZADOR
    participant C as SECUREVAULT (cliente)
    participant P as SECUREVAULT (proxy)
    participant S as SECUREVAULT (servidor)

    U->>C: Solicita listado de órdenes
    C->>P: Envía LISTAR_ORDENES cifrado con token
    P->>S: Reenvía paquete autenticado con HMAC
    S->>S: Detecta token inválido, expirado o revocado
    S-->>P: Deniega consulta (401)
    P-->>C: Reenvía rechazo
    C-->>U: Muestra mensaje de error en pantalla
```

---

### CU-04 — Flujo Normal: Consultar Documentos
```mermaid
sequenceDiagram
    participant AU as AUTORIZADOR
    participant C as SECUREVAULT (cliente)
    participant P as SECUREVAULT (proxy)
    participant S as SECUREVAULT (servidor)
    participant DB as SECUREVAULT (base de datos)

    AU->>C: Selecciona orden en tabla de GUI-Autorizador
    C->>P: Envía OBTENER_DOCUMENTOS cifrado con token
    P->>S: Reenvía paquete autenticado con HMAC
    S->>S: Valida token y permisos del rol
    S->>DB: Consulta documentos_orden
    DB-->>S: Devuelve documentos
    S-->>P: Envía documentos en Base64
    P-->>C: Reenvía documentos cifrados
    C-->>AU: Muestra archivos en Documentos de Respaldo
    AU->>C: Selecciona archivo y presiona Abrir Documento Seleccionado
    C->>C: Decodifica archivo, crea temporal y abre visor del sistema
```

### CU-04 — FA-01: Apertura de Escritorio No Soportada
```mermaid
sequenceDiagram
    participant AU as AUTORIZADOR
    participant C as SECUREVAULT (cliente)

    AU->>C: Presiona Abrir Documento Seleccionado en GUI-Autorizador
    C->>C: Crea archivo temporal y detecta entorno sin soporte de escritorio
    C-->>AU: Muestra en pantalla la ruta del archivo temporal guardado
```

### CU-04 — EX-01: Acceso No Autorizado u Orden Inexistente
```mermaid
sequenceDiagram
    participant AU as AUTORIZADOR
    participant C as SECUREVAULT (cliente)
    participant P as SECUREVAULT (proxy)
    participant S as SECUREVAULT (servidor)

    AU->>C: Selecciona orden en GUI-Autorizador
    C->>P: Envía OBTENER_DOCUMENTOS cifrado con token
    P->>S: Reenvía paquete autenticado con HMAC
    S->>S: Detecta orden inexistente o rol no autorizado
    S-->>P: Rechaza petición (403 / 404)
    P-->>C: Reenvía rechazo
    C-->>AU: Muestra error en GUI-Autorizador
```

### CU-04 — EX-02: Sin Documento Seleccionado
```mermaid
sequenceDiagram
    participant AU as AUTORIZADOR
    participant C as SECUREVAULT (cliente)

    AU->>C: Presiona Abrir Documento Seleccionado sin elegir archivo en GUI-Autorizador
    C-->>AU: Muestra aviso solicitando seleccionar un documento
```

---

### CU-05 — Flujo Normal: Aprobar Orden Financiera
```mermaid
sequenceDiagram
    participant AU as AUTORIZADOR
    participant C as SECUREVAULT (cliente)
    participant P as SECUREVAULT (proxy)
    participant S as SECUREVAULT (servidor)
    participant DB as SECUREVAULT (base de datos)

    AU->>C: Selecciona orden pendiente y presiona Aprobar Orden (MFA + Firma) en GUI-Autorizador
    C->>P: Envía SOLICITAR_MFA_AUTORIZACION cifrado
    P->>S: Reenvía paquete autenticado con HMAC
    S->>S: Genera código MFA y lo envía al correo del AUTORIZADOR
    S->>DB: Registra MFA_AUTORIZACION en bitácora
    S-->>P: Confirma envío de código MFA
    P-->>C: Reenvía confirmación
    C-->>AU: Muestra diálogo modal con teclado virtual
    AU->>C: Ingresa código MFA recibido por correo y confirma
    C->>C: Valida MFA, firma decisión APROBADA y limpia char[] MFA
    C->>P: Envía RESOLVER_ORDEN cifrado
    P->>S: Reenvía paquete autenticado con HMAC
    S->>S: Valida token, segregación, MFA, firma solicitante y firma autorizador
    S->>DB: Actualiza orden a APROBADA y registra ORDEN_APROBADA
    DB-->>S: Confirma transacción
    S-->>P: Confirma resolución (200)
    P-->>C: Reenvía confirmación
    C-->>AU: Refresca tabla en GUI-Autorizador
```

### CU-05 — FA-01: Rechazar Orden Financiera
```mermaid
sequenceDiagram
    participant AU as AUTORIZADOR
    participant C as SECUREVAULT (cliente)
    participant P as SECUREVAULT (proxy)
    participant S as SECUREVAULT (servidor)
    participant DB as SECUREVAULT (base de datos)

    AU->>C: Selecciona orden pendiente y presiona Rechazar Orden (Firma) en GUI-Autorizador
    C->>P: Envía SOLICITAR_MFA_AUTORIZACION cifrado
    P->>S: Reenvía paquete autenticado con HMAC
    S->>S: Genera código MFA y lo envía al correo del AUTORIZADOR
    S->>DB: Registra MFA_AUTORIZACION en bitácora
    S-->>P: Confirma envío de código MFA
    P-->>C: Reenvía confirmación
    C-->>AU: Muestra diálogo modal con teclado virtual
    AU->>C: Ingresa código MFA recibido por correo y confirma
    C->>C: Valida MFA, firma decisión RECHAZADA y limpia char[] MFA
    C->>P: Envía RESOLVER_ORDEN cifrado
    P->>S: Reenvía paquete autenticado con HMAC
    S->>S: Valida token, segregación, MFA, firma solicitante y firma autorizador
    S->>DB: Actualiza orden a RECHAZADA y registra ORDEN_RECHAZADA
    DB-->>S: Confirma transacción
    S-->>P: Confirma resolución (200)
    P-->>C: Reenvía confirmación
    C-->>AU: Refresca tabla en GUI-Autorizador
```

### CU-05 — FA-02: Cancelación del Diálogo MFA
```mermaid
sequenceDiagram
    participant AU as AUTORIZADOR
    participant C as SECUREVAULT (cliente)

    AU->>C: Cancela o cierra diálogo de teclado virtual en GUI-Autorizador
    C-->>AU: Aborta la operación sin enviar cambios
```

### CU-05 — EX-01: Intento de Autoaprobación o Autorechazo
```mermaid
sequenceDiagram
    participant AU as AUTORIZADOR
    participant C as SECUREVAULT (cliente)
    participant P as SECUREVAULT (proxy)
    participant S as SECUREVAULT (servidor)
    participant DB as SECUREVAULT (base de datos)

    AU->>C: Confirma resolución sobre una orden propia en GUI-Autorizador
    C->>P: Envía RESOLVER_ORDEN cifrado
    P->>S: Reenvía paquete autenticado con HMAC
    S->>S: Detecta que el AUTORIZADOR coincide con el solicitante
    S->>DB: Registra SEGREGACION_VIOLADA en bitácora
    S-->>P: Rechaza petición (403)
    P-->>C: Reenvía rechazo
    C-->>AU: Muestra mensaje de rechazo en GUI-Autorizador
```

### CU-05 — EX-02: Orden Ya Resuelta o Inexistente
```mermaid
sequenceDiagram
    participant AU as AUTORIZADOR
    participant C as SECUREVAULT (cliente)
    participant P as SECUREVAULT (proxy)
    participant S as SECUREVAULT (servidor)

    AU->>C: Confirma resolución en GUI-Autorizador
    C->>P: Envía RESOLVER_ORDEN cifrado
    P->>S: Reenvía paquete autenticado con HMAC
    S->>S: Detecta orden inexistente o en estado distinto de PENDIENTE
    S-->>P: Rechaza operación (404 / 409)
    P-->>C: Reenvía error
    C-->>AU: Muestra error en GUI-Autorizador
```

### CU-05 — EX-03: Código MFA Inválido o Expirado
```mermaid
sequenceDiagram
    participant AU as AUTORIZADOR
    participant C as SECUREVAULT (cliente)
    participant P as SECUREVAULT (proxy)
    participant S as SECUREVAULT (servidor)
    participant DB as SECUREVAULT (base de datos)

    AU->>C: Ingresa código MFA incorrecto o expirado en GUI-Autorizador
    C->>P: Envía RESOLVER_ORDEN cifrado
    P->>S: Reenvía paquete autenticado con HMAC
    S->>S: Detecta código MFA inválido o expirado
    S->>DB: Registra MFA_AUTORIZACION_FALLIDO en bitácora
    S-->>P: Rechaza resolución (401)
    P-->>C: Reenvía rechazo
    C-->>AU: Muestra error en GUI-Autorizador
```

### CU-05 — EX-04: Firma del Solicitante o del Autorizador Alterada
```mermaid
sequenceDiagram
    participant AU as AUTORIZADOR
    participant C as SECUREVAULT (cliente)
    participant P as SECUREVAULT (proxy)
    participant S as SECUREVAULT (servidor)
    participant DB as SECUREVAULT (base de datos)

    AU->>C: Confirma resolución en GUI-Autorizador
    C->>P: Envía RESOLVER_ORDEN cifrado
    P->>S: Reenvía paquete autenticado con HMAC
    S->>S: Detecta firma de solicitante o autorizador inválida
    S->>DB: Registra FIRMA_SOLICITANTE_ALTERADA / FIRMA_AUTORIZADOR_INVALIDA
    S-->>P: Rechaza operación (403) y conserva orden PENDIENTE
    P-->>C: Reenvía alerta
    C-->>AU: Muestra alerta de seguridad en GUI-Autorizador
```

### CU-05 — EX-05: Sesión Inválida, Expirada o Revocada
```mermaid
sequenceDiagram
    participant AU as AUTORIZADOR
    participant C as SECUREVAULT (cliente)
    participant P as SECUREVAULT (proxy)
    participant S as SECUREVAULT (servidor)

    AU->>C: Solicita MFA o envía RESOLVER_ORDEN en GUI-Autorizador
    C->>P: Envía petición cifrada con token
    P->>S: Reenvía paquete autenticado con HMAC
    S->>S: Detecta token inválido, expirado o revocado
    S-->>P: Deniega operación (401)
    P-->>C: Reenvía error
    C-->>AU: Muestra error en GUI-Autorizador
```

---

### CU-06 — Flujo Normal: Auditar Bitácora
```mermaid
sequenceDiagram
    participant AD as AUDITOR
    participant C as SECUREVAULT (cliente)
    participant P as SECUREVAULT (proxy)
    participant S as SECUREVAULT (servidor)
    participant DB as SECUREVAULT (base de datos)

    AD->>C: Abre GUI-Auditor o presiona Cargar Registros
    C->>P: Envía AUDITAR_BITACORA cifrado con token
    P->>S: Reenvía paquete autenticado con HMAC
    S->>S: Valida token y rol AUDITOR
    S->>DB: Consulta registros ordenados y guarda CONSULTA_BITACORA
    DB-->>S: Devuelve registros
    S-->>P: Entrega registros
    P-->>C: Reenvía registros cifrados
    C-->>AD: Muestra registros en tabla de GUI-Auditor
    AD->>C: Presiona Validar en GUI-Auditor
    loop Por cada registro cargado desde el primero
        C->>C: Verifica enlace hash_anterior y recalcula SHA-256
        C->>C: Marca fila visible como VÁLIDO
    end
    C-->>AD: Muestra resumen de totales en GUI-Auditor
```

### CU-06 — FA-01: Filtrar por Fecha y Limpiar Filtro
```mermaid
sequenceDiagram
    participant AD as AUDITOR
    participant C as SECUREVAULT (cliente)

    AD->>C: Selecciona fecha en Filtrar por fecha de GUI-Auditor
    C-->>AD: Muestra únicamente los registros de esa fecha
    AD->>C: Presiona Limpiar Filtro
    C-->>AD: Restablece la tabla con todos los registros cargados
```

### CU-06 — EX-01: Alteración / Tampering Detectada en Registro
```mermaid
sequenceDiagram
    participant AD as AUDITOR
    participant C as SECUREVAULT (cliente)

    AD->>C: Presiona Validar en GUI-Auditor
    loop Por cada registro cargado desde el primero
        C->>C: Recalcula SHA-256 y verifica enlace hash_anterior
        C->>C: Detecta discrepancia y marca fila como NO VÁLIDO (TAMPERING) sin detenerse
    end
    C-->>AD: Muestra filas marcadas y conteo de no válidos en GUI-Auditor
```

### CU-06 — EX-02: Sesión Inválida o Sin Registros Cargados
```mermaid
sequenceDiagram
    participant AD as AUDITOR
    participant C as SECUREVAULT (cliente)
    participant P as SECUREVAULT (proxy)
    participant S as SECUREVAULT (servidor)

    alt Sesión inválida o rol no autorizado
        AD->>C: Solicita cargar bitácora en GUI-Auditor
        C->>P: Envía AUDITAR_BITACORA cifrado
        P->>S: Reenvía paquete autenticado con HMAC
        S-->>P: Rechaza consulta (401 / 403)
        P-->>C: Reenvía error
        C-->>AD: Muestra error en GUI-Auditor
    else Sin registros cargados al presionar Validar
        AD->>C: Presiona Validar con lista vacía en GUI-Auditor
        C-->>AD: Muestra aviso sin ejecutar validación
    end
```

---

### CU-07 — Flujo Normal: Cerrar Sesión
```mermaid
sequenceDiagram
    participant U as USUARIO
    participant C as SECUREVAULT (cliente)
    participant P as SECUREVAULT (proxy)
    participant S as SECUREVAULT (servidor)
    participant DB as SECUREVAULT (base de datos)

    U->>C: Presiona Cerrar Sesión en GUI-Operador / GUI-Autorizador / GUI-Auditor
    C->>P: Envía LOGOUT cifrado con token
    P->>S: Reenvía paquete autenticado con HMAC
    S->>S: Valida token
    S->>DB: Registra hash del token en tokens_revocados y LOGOUT en bitácora
    DB-->>S: Confirma registro
    S-->>P: Confirma cierre (200)
    P-->>C: Reenvía confirmación
    C->>C: Limpia sesión local y redirige a GUI-Autenticación
```

### CU-07 — EX-01: Error de Comunicación o Token Ya Inválido
```mermaid
sequenceDiagram
    participant U as USUARIO
    participant C as SECUREVAULT (cliente)
    participant P as SECUREVAULT (proxy)
    participant S as SECUREVAULT (servidor)

    U->>C: Presiona Cerrar Sesión
    C->>P: Intenta enviar LOGOUT con token
    P->>S: Reenvía (o falla conexión de red)
    S-->>P: Rechaza (401) o sin respuesta
    P-->>C: Error de comunicación o rechazo
    C->>C: Registra aviso internamente sin interrumpir al USUARIO
    C->>C: Limpia sesión local y redirige a GUI-Autenticación
```
