# Estándar de Código — **SECUREVAULT** (Equipo 4)

Este documento define las reglas de estilo, seguridad y calidad para los proyectos del sistema (`SecureVault-Cliente`, `SecureVault-Proxy` y `SecureVault-Servidor`), manteniendo independencia total entre proyectos.

---

## 1. Principios Generales y Modularización
- **Legibilidad ante todo:** La claridad y facilidad de lectura del código tienen prioridad por encima de cualquier optimización estética o abreviación; preferir nombres explícitos, flujo lineal y retornos tempranos.
- **Principio de Responsabilidad Única (SRP):** Cada clase debe tener una única razón de cambio y una sola responsabilidad bien definida (separar transporte/red, controladores de interfaz, lógica de negocio, criptografía, configuración y acceso a datos).
- Evitar duplicación de lógica dentro de un mismo proyecto extrayendo métodos o clases auxiliares cuando un flujo se repita.
- Mantener los métodos cortos, con responsabilidad única, anidación superficial y retornos tempranos (*early return*).

---

## 2. Manejo de Excepciones
- **Prohibido `catch (Exception ex)` genérico:** Capturar únicamente las excepciones específicas que correspondan (`IOException`, `SQLException`, `GeneralSecurityException`, `JsonSyntaxException`, `IllegalArgumentException`, etc.).
- **Prohibido silenciar excepciones:** Todo bloque `catch` debe registrar el error o propagar un resultado controlado; nunca dejar un `catch` vacío ni retornar `false` sin registro.
- **No filtrar detalles internos al cliente:** Ante fallos inesperados (`500`), registrar el detalle técnico en el servidor y devolver al cliente un mensaje genérico (`"Error interno del servidor"`), nunca `ex.getMessage()`.
- **Nombrado de excepciones:** Usar siempre `ex` como identificador de la excepción capturada.

---

## 3. Código Muerto y Comentarios
- Eliminar imports no utilizados, variables sin uso, métodos muertos y plantillas autogeneradas (`Click nbfs://...`, `@author` genéricos o `TODO`).
- Comentar únicamente el **por qué** de decisiones no obvias (reglas de negocio o restricciones criptográficas); evitar comentarios que describan lo que el código ya expresa.

---

## 4. Visibilidad, Nombrado y Constantes
- **Encapsulamiento:** Declarar los atributos con la visibilidad mínima necesaria (`private` / `private final`) y exponer acceso controlado mediante constructores, getters o métodos de dominio.
- **Prefijos consistentes en JavaFX:**
  - `tf` (`TextField`), `pf` (`PasswordField`), `ta` (`TextArea`), `lb` (`Label`), `btn` (`Button`), `tv` (`TableView`), `lv` (`ListView`), `vb` (`VBox`), `dp` (`DatePicker`).
  - Manejadores de eventos: `handleBtn...` / `handleFiltro...`.
- **Nombres descriptivos:** Prohibidos nombres genéricos o abreviaciones ambiguas como `lbl1`, `lbl2`, `tmp`, `datos2`.
- **Prohibidos los números mágicos:** Códigos de estado (`HTTP_OK`, `HTTP_BAD_REQUEST`, `HTTP_UNAUTHORIZED`, `HTTP_FORBIDDEN`, `HTTP_NOT_FOUND`, `HTTP_CONFLICT`, `HTTP_PAYLOAD_TOO_LARGE`, `HTTP_TOO_MANY_REQUESTS`, `HTTP_INTERNAL_ERROR`), límites de tamaño, longitudes y puertos por defecto deben declararse como `private static final` en `UPPER_SNAKE_CASE`.

---

## 5. Formato y Estilo
- **Llaves (estilo Java / K&R):** Apertura `{` en la misma línea de la declaración, cierre `}` en línea propia:
  ```java
  if (condicion) {
      hacerAlgo();
  } else {
      hacerOtraCosa();
  }
  ```
- **Indentación:** 4 espacios por nivel (sin tabuladores).
- **Orden de miembros en clase:** Constantes (`static final`), atributos de instancia, constructores, métodos públicos y métodos privados.
