# Documentación de Ingeniería de Software — SecureVault (Equipo 4)

## 1. Diagrama de Casos de Uso

```mermaid
flowchart LR
    OP["Operador / Solicitante"]
    AU["Autorizador / Supervisor"]
    AD["Oficial de Seguridad / Auditor"]

    subgraph SecureVault["Sistema SecureVault"]
        CU1(["CU-01: Autenticar Usuario"])
        CU2(["CU-02: Registrar Orden Financiera"])
        CU3(["CU-03: Consultar Órdenes"])
        CU4(["CU-04: Consultar Documentos"])
        CU5(["CU-05: Evaluar Orden Financiera"])
        CU6(["CU-06: Auditar Bitácora"])
        CU7(["CU-07: Cerrar Sesión"])
    end

    OP --> CU1
    OP --> CU2
    OP --> CU3
    OP --> CU7

    AU --> CU1
    AU --> CU3
    AU --> CU4
    AU --> CU5
    AU --> CU7

    AD --> CU1
    AD --> CU6
    AD --> CU7
```

---

## 2. Descripción Detallada de Casos de Uso

### CU-01: Autenticar Usuario
- **Actores:** Operador, Autorizador, Auditor.
- **Propósito:** Verificar la identidad del usuario mediante credenciales y un segundo factor de autenticación antes de otorgarle acceso a su panel.
- **Precondiciones:** El usuario está registrado y activo en el sistema.
- **Flujo Normal:**
  1. El usuario ingresa su nombre de usuario y contraseña.
  2. El sistema valida las credenciales de forma segura y borra la contraseña de la memoria temporal.
  3. El sistema genera un código temporal de verificación (MFA) y lo envía al usuario.
  4. El usuario ingresa el código temporal recibido.
  5. El sistema valida el código, genera un token de sesión con su rol, registra el acceso en la bitácora y muestra el panel correspondiente.
- **Flujo de Excepción E1 (Credenciales incorrectas):**
  - El sistema incrementa el contador de intentos fallidos, registra el evento en la bitácora y rechaza el acceso. Al acumular 5 intentos fallidos, bloquea la cuenta.
- **Flujo de Excepción E2 (Código MFA inválido o expirado):**
  - El sistema rechaza la verificación, registra el fallo en la bitácora y solicita repetir el proceso.

---

### CU-02: Registrar Orden Financiera
- **Actor:** Operador / Solicitante.
- **Propósito:** Emitir una nueva solicitud de orden financiera respaldada por documentos y firmada digitalmente para garantizar no repudio.
- **Precondiciones:** El usuario inició sesión con el rol de Operador y cuenta con su llave privada local.
- **Flujo Normal:**
  1. El operador captura el monto, el beneficiario y la descripción de la orden.
  2. El operador adjunta entre 1 y 5 documentos de respaldo (PDF o imagen).
  3. El sistema firma digitalmente los datos de la orden (el proceso, no los documentos) con la llave privada del operador.
  4. El sistema valida el formato de los datos, la cantidad y tipo de documentos, y verifica la firma del operador.
  5. El sistema cifra los datos sensibles, almacena la orden y sus documentos, y registra la operación en la bitácora.
- **Flujo de Excepción E1 (Datos o documentos inválidos):**
  - Si el monto no es positivo, falta algún dato obligatorio o se adjuntan menos de 1 o más de 5 documentos (o un formato no permitido), el sistema rechaza la solicitud.
- **Flujo de Excepción E2 (Firma digital inválida):**
  - Si la firma no corresponde al operador, el sistema rechaza la orden y registra la alerta en la bitácora.

---

### CU-03: Consultar Órdenes
- **Actores:** Operador, Autorizador.
- **Propósito:** Visualizar el listado y detalle de las órdenes registradas según los permisos del rol.
- **Precondiciones:** El usuario tiene una sesión activa válida.
- **Flujo Normal:**
  1. El usuario solicita la lista de órdenes.
  2. El sistema verifica el permiso del usuario: si es Operador devuelve únicamente sus propias órdenes; si es Autorizador devuelve todas las órdenes.
  3. El sistema descifra los campos sensibles y muestra la información al usuario.
- **Flujo de Excepción E1 (Sesión expirada o revocada):**
  - El sistema deniega la consulta y solicita volver a iniciar sesión.

---

### CU-04: Consultar Documentos
- **Actor:** Autorizador / Supervisor.
- **Propósito:** Abrir y revisar los documentos de respaldo adjuntos a una orden para tomar una decisión informada.
- **Precondiciones:** El usuario tiene sesión activa como Autorizador y ha seleccionado una orden existente.
- **Flujo Normal:**
  1. El autorizador selecciona una orden de la lista.
  2. El sistema recupera los documentos de respaldo asociados a dicha orden.
  3. El autorizador selecciona un documento y el sistema lo abre para su revisión visual.
- **Flujo de Excepción E1 (Acceso no autorizado):**
  - Si un usuario sin permisos intenta consultar documentos de una orden ajena, el sistema deniega la operación.

---

### CU-05: Evaluar Orden Financiera
- **Actor:** Autorizador / Supervisor.
- **Propósito:** Emitir la resolución final (aprobación o rechazo) sobre una orden pendiente con verificación de integridad y no repudio.
- **Precondiciones:** El autorizador tiene sesión activa, la orden está en estado pendiente y pertenece a un solicitante distinto al autorizador.
- **Flujo Normal (Aprobar orden):**
  1. El autorizador decide aprobar la orden seleccionada.
  2. El sistema genera y solicita un código de verificación MFA al autorizador.
  3. El autorizador ingresa el código MFA y firma digitalmente la decisión de aprobación.
  4. El sistema verifica que el autorizador no sea el mismo solicitante, valida el código MFA, comprueba la integridad y autenticidad de la firma del solicitante y valida la firma del autorizador.
  5. El sistema actualiza el estado de la orden a aprobada y registra el evento en la bitácora.
- **Flujo Alterno A1 (Rechazar orden):**
  1. El autorizador selecciona rechazar la orden.
  2. El sistema genera y solicita un código de verificación MFA al autorizador mediante el teclado virtual.
  3. El autorizador ingresa el código MFA y firma digitalmente la decisión de rechazo.
  4. El sistema verifica segregación de funciones, código MFA, integridad de la firma del solicitante y firma del autorizador.
  5. El sistema actualiza el estado de la orden a rechazada y registra el evento en la bitácora.
- **Flujo de Excepción E1 (Intento de autoaprobación):**
  - Si el usuario intenta resolver su propia solicitud, el sistema bloquea la acción y registra la violación de segregación de funciones.
- **Flujo de Excepción E2 (Firma o datos del solicitante alterados — Bloqueo forense):**
  - Si al aprobar o rechazar se detecta que la firma del solicitante o los datos cifrados de la orden fueron alterados en la base de datos, el sistema rechaza la operación (`403`), registra la alerta de seguridad en la bitácora y mantiene la orden congelada en estado `PENDIENTE` para preservar la evidencia forense.

---

### CU-06: Auditar Bitácora
- **Actor:** Oficial de Seguridad / Auditor.
- **Propósito:** Verificar elemento por elemento que los registros históricos de seguridad no hayan sido alterados manualmente.
- **Precondiciones:** El usuario tiene sesión activa con el rol de Auditor.
- **Flujo Normal:**
  1. El auditor consulta los registros de la bitácora de seguridad.
  2. El auditor solicita la validación de integridad.
  3. El sistema recorre uno por uno todos los registros, recalculando la huella criptográfica encadenada de cada elemento.
  4. El sistema indica individualmente para cada registro si es válido.
- **Flujo de Excepción E1 (Alteración detectada):**
  - Si un registro fue modificado o eliminado en la base de datos, el sistema marca ese registro (y los afectados en la cadena) como no válido, sin detener la revisión del resto de elementos ni ejecutar acciones correctivas.

---

### CU-07: Cerrar Sesión
- **Actores:** Operador, Autorizador, Auditor.
- **Propósito:** Finalizar la sesión del usuario e invalidar su token de acceso para evitar reutilización.
- **Precondiciones:** El usuario tiene una sesión activa.
- **Flujo Normal:**
  1. El usuario solicita cerrar su sesión.
  2. El sistema registra el token actual en la lista de tokens revocados, anota el cierre en la bitácora y regresa a la pantalla de inicio de sesión.
- **Flujo de Excepción E1 (Uso posterior del token revocado):**
  - Si alguien intenta reutilizar el token cerrado en una nueva petición, el sistema lo detecta en la lista de revocados y rechaza la operación.

---

## 3. Diagramas de Secuencia (Por Caso de Uso y Flujo)

### CU-01 — Flujo Normal: Autenticación Exitosa
```mermaid
sequenceDiagram
    participant U as Usuario
    participant C as Cliente Visual
    participant P as Proxy / Firewall
    participant S as Servidor Central
    participant DB as Base de Datos

    U->>C: Ingresa usuario y contraseña
    C->>P: Envía credenciales cifradas
    P->>S: Reenvía petición autenticada
    S->>DB: Consulta datos del usuario
    S->>S: Verifica contraseña y genera código MFA
    S->>DB: Registra solicitud MFA en bitácora
    S-->>C: Solicita código MFA
    U->>C: Ingresa código MFA
    C->>P: Envía código MFA cifrado
    P->>S: Reenvía petición autenticada
    S->>S: Valida MFA y genera token de sesión
    S->>DB: Registra acceso exitoso en bitácora
    S-->>C: Entrega token y rol de usuario
```

### CU-01 — Flujo de Excepción E1: Credenciales Inválidas
```mermaid
sequenceDiagram
    participant U as Usuario
    participant C as Cliente Visual
    participant P as Proxy / Firewall
    participant S as Servidor Central
    participant DB as Base de Datos

    U->>C: Ingresa credenciales incorrectas
    C->>P: Envía petición cifrada
    P->>S: Reenvía petición autenticada
    S->>DB: Consulta usuario
    S->>S: Detecta contraseña incorrecta
    S->>DB: Incrementa intentos fallidos y registra fallo
    S-->>C: Rechaza acceso (Credenciales inválidas / Cuenta bloqueada)
```

### CU-01 — Flujo de Excepción E2: Código MFA Inválido o Expirado
```mermaid
sequenceDiagram
    participant U as Usuario
    participant C as Cliente Visual
    participant P as Proxy / Firewall
    participant S as Servidor Central
    participant DB as Base de Datos

    U->>C: Ingresa código MFA incorrecto o vencido
    C->>P: Envía verificación cifrada
    P->>S: Reenvía petición autenticada
    S->>S: Detecta código inválido o expirado
    S->>DB: Registra fallo MFA en bitácora
    S-->>C: Rechaza acceso (Código inválido o expirado)
```

### CU-02 — Flujo Normal: Registro de Orden Financiera
```mermaid
sequenceDiagram
    participant OP as Operador
    participant C as Cliente Visual
    participant P as Proxy / Firewall
    participant S as Servidor Central
    participant DB as Base de Datos

    OP->>C: Captura datos y adjunta 1 a 5 documentos
    C->>C: Firma los datos de la orden con llave privada
    C->>P: Envía orden, documentos, firma y token cifrados
    P->>S: Reenvía petición autenticada
    S->>S: Valida token, datos, documentos y firma del operador
    S->>S: Cifra campos sensibles
    S->>DB: Guarda orden, documentos y evento en bitácora
    S-->>C: Confirma registro de orden
```

### CU-02 — Flujo de Excepción E1 y E2: Datos Inválidos o Firma Inválida
```mermaid
sequenceDiagram
    participant C as Cliente Visual
    participant P as Proxy / Firewall
    participant S as Servidor Central
    participant DB as Base de Datos

    C->>P: Envía orden cifrada
    P->>S: Reenvía petición autenticada
    alt Datos o cantidad de documentos fuera de regla
        S-->>C: Rechaza solicitud por validación de negocio
    else Firma digital no coincide con el operador
        S->>DB: Registra alerta de firma inválida
        S-->>C: Rechaza solicitud por fallo de no repudio
    end
```

### CU-03 — Flujo Normal y Excepción: Consultar Órdenes
```mermaid
sequenceDiagram
    participant U as Operador / Autorizador
    participant C as Cliente Visual
    participant P as Proxy / Firewall
    participant S as Servidor Central
    participant DB as Base de Datos

    U->>C: Solicita listado de órdenes
    C->>P: Envía consulta con token cifrado
    P->>S: Reenvía petición autenticada
    alt Token válido
        S->>DB: Consulta órdenes según el rol
        S->>S: Descifra campos sensibles
        S-->>C: Devuelve listado de órdenes
    else Token inválido o revocado
        S-->>C: Deniega consulta
    end
```

### CU-04 — Flujo Normal y Excepción: Consultar Documentos
```mermaid
sequenceDiagram
    participant AU as Autorizador
    participant C as Cliente Visual
    participant P as Proxy / Firewall
    participant S as Servidor Central
    participant DB as Base de Datos

    AU->>C: Selecciona orden para revisar respaldo
    C->>P: Solicita documentos de la orden
    P->>S: Reenvía petición autenticada
    alt Rol autorizado
        S->>DB: Obtiene documentos adjuntos
        S-->>C: Entrega documentos para visualización
    else Rol sin permiso
        S-->>C: Deniega acceso a documentos
    end
```

### CU-05 — Flujo Normal: Aprobar Orden Financiera
```mermaid
sequenceDiagram
    participant AU as Autorizador
    participant C as Cliente Visual
    participant P as Proxy / Firewall
    participant S as Servidor Central
    participant DB as Base de Datos

    AU->>C: Solicita aprobar orden
    C->>P: Pide código MFA de autorización
    P->>S: Reenvía petición autenticada
    S-->>C: Genera código MFA
    AU->>C: Ingresa código MFA y confirma aprobación
    C->>C: Firma decisión con llave privada del autorizador
    C->>P: Envía aprobación, MFA y firma cifrados
    P->>S: Reenvía petición autenticada
    S->>S: Verifica segregación de funciones y MFA
    S->>S: Verifica firma del solicitante y firma del autorizador
    S->>DB: Actualiza orden como APROBADA y registra bitácora
    S-->>C: Confirma aprobación
```

### CU-05 — Flujo Alterno A1: Rechazar Orden Financiera
```mermaid
sequenceDiagram
    participant AU as Autorizador
    participant C as Cliente Visual
    participant P as Proxy / Firewall
    participant S as Servidor Central
    participant DB as Base de Datos

    AU->>C: Selecciona rechazar orden
    C->>P: Pide código MFA de autorización
    P->>S: Reenvía petición autenticada
    S-->>C: Genera código MFA
    AU->>C: Ingresa código MFA y firma decisión de rechazo
    C->>P: Envía rechazo, MFA y firma cifrados
    P->>S: Reenvía petición autenticada
    S->>S: Verifica segregación, MFA, firma del solicitante y firma del autorizador
    S->>DB: Actualiza orden como RECHAZADA y registra bitácora
    S-->>C: Confirma rechazo
```

### CU-05 — Flujo de Excepción E1 y E2: Autoaprobación o Integridad Alterada
```mermaid
sequenceDiagram
    participant C as Cliente Visual
    participant P as Proxy / Firewall
    participant S as Servidor Central
    participant DB as Base de Datos

    C->>P: Envía solicitud de resolución (aprobación o rechazo)
    P->>S: Reenvía petición autenticada
    alt Mismo solicitante intenta resolver
        S->>DB: Registra violación de segregación
        S-->>C: Rechaza operación (Prohibido autoaprobar)
    else Firma o datos cifrados del solicitante alterados
        S->>DB: Registra alerta de integridad alterada
        S-->>C: Rechaza operación y congela orden en PENDIENTE (Bloqueo forense)
    end
```

### CU-06 — Flujo Normal y Excepción: Auditar Bitácora
```mermaid
sequenceDiagram
    participant AD as Auditor
    participant C as Cliente Visual
    participant P as Proxy / Firewall
    participant S as Servidor Central
    participant DB as Base de Datos

    AD->>C: Solicita cargar bitácora
    C->>P: Envía petición con token de Auditor
    P->>S: Reenvía petición autenticada
    S->>DB: Consulta todos los registros históricos
    S->>DB: Registra consulta en bitácora
    S-->>C: Entrega registros
    AD->>C: Presiona Validar
    loop Por cada registro individual
        C->>C: Recalcula huella criptográfica encadenada
        alt Coincide con la huella almacenada
            C->>C: Marca elemento como VÁLIDO
        else Discrepancia detectada
            C->>C: Marca elemento como NO VÁLIDO
        end
    end
```

### CU-07 — Flujo Normal y Excepción: Cerrar Sesión
```mermaid
sequenceDiagram
    participant U as Usuario
    participant C as Cliente Visual
    participant P as Proxy / Firewall
    participant S as Servidor Central
    participant DB as Base de Datos

    U->>C: Solicita cerrar sesión
    C->>P: Envía petición de cierre con token
    P->>S: Reenvía petición autenticada
    S->>DB: Guarda token en lista de revocados y registra cierre
    S-->>C: Confirma cierre de sesión
    Note over C,S: Si se intenta usar el mismo token después:
    C->>P: Petición con token revocado
    P->>S: Reenvía petición autenticada
    S->>DB: Verifica token en lista de revocados
    S-->>C: Rechaza petición (Token revocado)
```
