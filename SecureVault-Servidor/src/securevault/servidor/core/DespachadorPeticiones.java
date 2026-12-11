package securevault.servidor.core;

import com.google.gson.Gson;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.List;
import securevault.servidor.dao.BitacoraDAO;
import securevault.servidor.dao.OrdenDAO;
import securevault.servidor.dao.UsuarioDAO;
import securevault.servidor.dominio.ListaDocumentos;
import securevault.servidor.dominio.MontoPositivo;
import securevault.servidor.dominio.TextoSeguro;
import securevault.servidor.modelo.DocumentoDTO;
import securevault.servidor.modelo.OrdenDTO;
import securevault.servidor.modelo.PeticionCliente;
import securevault.servidor.modelo.RegistroBitacoraDTO;
import securevault.servidor.modelo.RespuestaServidor;
import securevault.servidor.seguridad.CifradoHibridoUtil;
import securevault.servidor.seguridad.EmailService;
import securevault.servidor.seguridad.FirmaDigitalUtil;
import securevault.servidor.seguridad.GestorMFA;
import securevault.servidor.seguridad.GestorTokens;
import securevault.servidor.seguridad.HashPassword;
import securevault.servidor.seguridad.ReadOnceUtil;
import securevault.servidor.seguridad.Validador;

public class DespachadorPeticiones {

    private static final int MAX_INTENTOS_FALLIDOS = 5;
    private static final int HTTP_OK = 200;
    private static final int HTTP_BAD_REQUEST = 400;
    private static final int HTTP_UNAUTHORIZED = 401;
    private static final int HTTP_FORBIDDEN = 403;
    private static final int HTTP_NOT_FOUND = 404;
    private static final int HTTP_CONFLICT = 409;
    private static final int HTTP_INTERNAL_ERROR = 500;
    private static final Gson GSON = new Gson();

    private final ConfigServidor config;
    private final ConexionBD conexionBD;
    private final GestorTokens gestorTokens;
    private final GestorMFA gestorMFA = new GestorMFA();
    private final EmailService emailService;
    private final UsuarioDAO usuarioDAO = new UsuarioDAO();
    private final OrdenDAO ordenDAO = new OrdenDAO();
    private final BitacoraDAO bitacoraDAO = new BitacoraDAO();

    public DespachadorPeticiones(ConfigServidor config) {
        this.config = config;
        this.conexionBD = new ConexionBD(config);
        this.gestorTokens = new GestorTokens(config.getJwtSecret(), config.getJwtExpiracionMinutos());
        this.emailService = new EmailService(config);
    }

    public RespuestaServidor procesar(PeticionCliente peticion) {
        if (peticion == null || peticion.getAccion() == null) {
            return new RespuestaServidor(false, HTTP_BAD_REQUEST, "Acción no especificada", null);
        }
        try (Connection conn = conexionBD.obtenerConexion()) {
            switch (peticion.getAccion()) {
                case "LOGIN":
                    return manejarLogin(conn, peticion.getPayloadJson());
                case "VERIFICAR_MFA":
                    return manejarVerificarMfa(conn, peticion.getPayloadJson());
                case "LOGOUT":
                    return manejarLogout(conn, peticion.getToken());
                case "CREAR_ORDEN":
                    return manejarCrearOrden(conn, peticion.getToken(), peticion.getPayloadJson());
                case "LISTAR_ORDENES":
                    return manejarListarOrdenes(conn, peticion.getToken());
                case "OBTENER_DOCUMENTOS":
                    return manejarObtenerDocumentos(conn, peticion.getToken(), peticion.getPayloadJson());
                case "SOLICITAR_MFA_AUTORIZACION":
                    return manejarSolicitarMfaAutorizacion(conn, peticion.getToken(), peticion.getPayloadJson());
                case "RESOLVER_ORDEN":
                    return manejarResolverOrden(conn, peticion.getToken(), peticion.getPayloadJson());
                case "AUDITAR_BITACORA":
                    return manejarAuditarBitacora(conn, peticion.getToken());
                default:
                    return new RespuestaServidor(false, HTTP_BAD_REQUEST, "Acción desconocida: " + peticion.getAccion(), null);
            }
        } catch (IllegalArgumentException ex) {
            String mensaje = ex.getMessage() != null ? ex.getMessage() : "Solicitud inválida.";
            return new RespuestaServidor(false, HTTP_BAD_REQUEST, mensaje, null);
        } catch (JsonParseException | IllegalStateException ex) {
            return new RespuestaServidor(false, HTTP_BAD_REQUEST, "Formato de datos inválido.", null);
        } catch (SQLException | GeneralSecurityException ex) {
            System.err.println("[SERVIDOR] Error en acción " + peticion.getAccion() + ": " + ex.getMessage());
            return new RespuestaServidor(false, HTTP_INTERNAL_ERROR, "Error interno del servidor.", null);
        }
    }

    private RespuestaServidor manejarLogin(Connection conn, String payloadJson)
            throws SQLException, GeneralSecurityException {
        JsonObject req = parsearJsonObjeto(payloadJson);
        String usuario = Validador.validarUsuario(obtenerTextoObligatorio(req, "usuario"));
        char[] passwordChars = obtenerTextoObligatorio(req, "password").toCharArray();
        try {
            try {
                Validador.validarPassword(passwordChars);
            } catch (IllegalArgumentException ex) {
                return new RespuestaServidor(false, HTTP_UNAUTHORIZED, "Credenciales inválidas", null);
            }
            UsuarioDAO.UsuarioRecord u = usuarioDAO.buscarPorUsuario(conn, usuario);
            if (u == null || !u.activo) {
                bitacoraDAO.registrar(conn, null, "LOGIN_FALLIDO", "Intento con usuario inexistente o inactivo: " + usuario);
                return new RespuestaServidor(false, HTTP_UNAUTHORIZED, "Credenciales inválidas", null);
            }
            if (u.intentosFallidos >= MAX_INTENTOS_FALLIDOS) {
                bitacoraDAO.registrar(conn, u.idUsuario, "CUENTA_BLOQUEADA", "Cuenta bloqueada por intentos fallidos");
                return new RespuestaServidor(false, HTTP_FORBIDDEN, "Cuenta bloqueada por múltiples intentos fallidos", null);
            }
            if (!HashPassword.verificar(passwordChars, u.salt, u.hashPassword)) {
                usuarioDAO.incrementarIntentosFallidos(conn, u.idUsuario);
                bitacoraDAO.registrar(conn, u.idUsuario, "LOGIN_FALLIDO", "Contraseña incorrecta para " + usuario);
                return new RespuestaServidor(false, HTTP_UNAUTHORIZED, "Credenciales inválidas", null);
            }

            boolean smtpActivo = enviarCodigoMfa("login:" + usuario, u.secretoMfa);
            bitacoraDAO.registrar(conn, u.idUsuario, "MFA_SOLICITADO", "Código MFA generado para " + usuario);
            JsonObject resp = new JsonObject();
            resp.addProperty("mfaRequerido", true);
            String mensajeMfa = smtpActivo
                    ? "Código MFA enviado a su correo registrado."
                    : "Código MFA generado.";
            resp.addProperty("mensaje", mensajeMfa);
            return new RespuestaServidor(true, HTTP_OK, "MFA requerido", resp.toString());
        } finally {
            ReadOnceUtil.limpiar(passwordChars);
        }
    }

    private RespuestaServidor manejarVerificarMfa(Connection conn, String payloadJson)
            throws SQLException, GeneralSecurityException {
        JsonObject req = parsearJsonObjeto(payloadJson);
        String usuario = Validador.validarUsuario(obtenerTextoObligatorio(req, "usuario"));
        String codigo = Validador.validarCodigoMfa(obtenerTextoObligatorio(req, "codigo"));

        UsuarioDAO.UsuarioRecord u = usuarioDAO.buscarPorUsuario(conn, usuario);
        if (u == null || !u.activo) {
            return new RespuestaServidor(false, HTTP_UNAUTHORIZED, "Usuario inválido", null);
        }
        if (!gestorMFA.validarCodigo("login:" + usuario, codigo)) {
            bitacoraDAO.registrar(conn, u.idUsuario, "MFA_FALLIDO", "Código MFA inválido o expirado para " + usuario);
            return new RespuestaServidor(false, HTTP_UNAUTHORIZED, "Código MFA inválido o expirado", null);
        }

        usuarioDAO.resetearIntentosFallidos(conn, u.idUsuario);
        String token = gestorTokens.generarToken(u.idUsuario, u.usuario, u.rol);
        bitacoraDAO.registrar(conn, u.idUsuario, "LOGIN_EXITOSO", "Sesión iniciada con rol " + u.rol);

        JsonObject resp = new JsonObject();
        resp.addProperty("token", token);
        resp.addProperty("idUsuario", u.idUsuario);
        resp.addProperty("usuario", u.usuario);
        resp.addProperty("rol", u.rol);
        return new RespuestaServidor(true, HTTP_OK, "Autenticación completa", resp.toString());
    }

    private RespuestaServidor manejarLogout(Connection conn, String token)
            throws SQLException, GeneralSecurityException {
        JsonObject claims = gestorTokens.validarYExtraerPayload(token, conn);
        if (claims == null) {
            return new RespuestaServidor(false, HTTP_UNAUTHORIZED, "Token inválido", null);
        }
        gestorTokens.revocarToken(token, conn);
        bitacoraDAO.registrar(conn, claims.get("uid").getAsInt(), "LOGOUT", "Token revocado al cerrar sesión");
        return new RespuestaServidor(true, HTTP_OK, "Sesión cerrada", null);
    }

    private RespuestaServidor manejarCrearOrden(Connection conn, String token, String payloadJson)
            throws SQLException, GeneralSecurityException {
        ResultadoAuth auth = autenticarYAutorizar(conn, token, "intentó crear orden", "OPERADOR");
        if (auth.error != null) {
            return auth.error;
        }
        int uid = auth.claims.get("uid").getAsInt();
        String username = auth.claims.get("sub").getAsString();
        OrdenDTO ordenReq = GSON.fromJson(payloadJson, OrdenDTO.class);
        if (ordenReq == null) {
            return new RespuestaServidor(false, HTTP_BAD_REQUEST, "Datos de orden vacíos", null);
        }

        MontoPositivo monto = new MontoPositivo(ordenReq.getMonto());
        TextoSeguro beneficiario = new TextoSeguro(ordenReq.getBeneficiario(), "Beneficiario", 2, 120);
        TextoSeguro descripcion = new TextoSeguro(ordenReq.getDescripcion(), "Descripción", 4, 400);
        ListaDocumentos docs = new ListaDocumentos(ordenReq.getDocumentos());

        ordenReq.setIdSolicitante(uid);
        ordenReq.setMonto(monto.getValorFormateado());
        ordenReq.setBeneficiario(beneficiario.getValor());
        ordenReq.setDescripcion(descripcion.getValor());

        PublicKey pubSolicitante = obtenerLlavePublica(conn, username, uid);
        if (!FirmaDigitalUtil.verificarRSA(ordenReq.obtenerCadenaFirmaSolicitante(), ordenReq.getFirmaSolicitante(), pubSolicitante)) {
            bitacoraDAO.registrar(conn, uid, "FIRMA_INVALIDA", "Firma digital del solicitante inválida al crear orden");
            return new RespuestaServidor(false, HTTP_FORBIDDEN, "Firma digital del solicitante inválida (No Repudio fallido)", null);
        }

        int idOrdenGenerado;
        conn.setAutoCommit(false);
        try {
            idOrdenGenerado = ordenDAO.crearOrden(conn, uid, monto, beneficiario, descripcion,
                    ordenReq.getFirmaSolicitante(), docs, config.getAesReposoKey());
            conn.commit();
        } catch (SQLException | GeneralSecurityException | IllegalArgumentException ex) {
            conn.rollback();
            throw ex;
        } finally {
            conn.setAutoCommit(true);
        }

        bitacoraDAO.registrar(conn, uid, "CREAR_ORDEN",
                "Orden #" + idOrdenGenerado + " creada por $" + monto.getValorFormateado() + " con " + docs.getDocumentos().size() + " documentos");

        JsonObject resp = new JsonObject();
        resp.addProperty("idOrden", idOrdenGenerado);
        return new RespuestaServidor(true, HTTP_OK, "Orden #" + idOrdenGenerado + " registrada y firmada correctamente", resp.toString());
    }

    private RespuestaServidor manejarListarOrdenes(Connection conn, String token)
            throws SQLException, GeneralSecurityException {
        ResultadoAuth auth = autenticarYAutorizar(conn, token, "intentó listar órdenes", "OPERADOR", "AUTORIZADOR");
        if (auth.error != null) {
            return auth.error;
        }
        int uid = auth.claims.get("uid").getAsInt();
        String rol = auth.claims.get("role").getAsString();
        List<OrdenDTO> ordenes = ordenDAO.listarOrdenes(conn, rol, uid, config.getAesReposoKey());
        return new RespuestaServidor(true, HTTP_OK, "Órdenes consultadas", GSON.toJson(ordenes));
    }

    private RespuestaServidor manejarObtenerDocumentos(Connection conn, String token, String payloadJson)
            throws SQLException, GeneralSecurityException {
        ResultadoAuth auth = autenticarYAutorizar(conn, token, "intentó descargar documentos", "OPERADOR", "AUTORIZADOR");
        if (auth.error != null) {
            return auth.error;
        }
        int uid = auth.claims.get("uid").getAsInt();
        String rol = auth.claims.get("role").getAsString();
        JsonObject req = parsearJsonObjeto(payloadJson);
        int idOrden = obtenerEnteroObligatorio(req, "idOrden");

        ResultadoOrden resOrden = obtenerOrdenVerificada(conn, idOrden, uid);
        if (resOrden.error != null) {
            return resOrden.error;
        }
        if ("OPERADOR".equals(rol) && resOrden.orden.getIdSolicitante() != uid) {
            return new RespuestaServidor(false, HTTP_FORBIDDEN, "No tiene permiso para ver documentos de otra orden", null);
        }

        List<DocumentoDTO> docs = ordenDAO.obtenerDocumentos(conn, idOrden);
        return new RespuestaServidor(true, HTTP_OK, "Documentos obtenidos", GSON.toJson(docs));
    }

    private RespuestaServidor manejarSolicitarMfaAutorizacion(Connection conn, String token, String payloadJson)
            throws SQLException, GeneralSecurityException {
        ResultadoAuth auth = autenticarYAutorizar(conn, token, "intentó solicitar MFA de aprobación", "AUTORIZADOR");
        if (auth.error != null) {
            return auth.error;
        }
        int uid = auth.claims.get("uid").getAsInt();
        String username = auth.claims.get("sub").getAsString();

        JsonObject req = parsearJsonObjeto(payloadJson);
        int idOrden = obtenerEnteroObligatorio(req, "idOrden");
        ResultadoOrden resOrden = obtenerOrdenVerificada(conn, idOrden, uid);
        if (resOrden.error != null) {
            return resOrden.error;
        }
        OrdenDTO orden = resOrden.orden;
        if (orden.getIdSolicitante() == uid) {
            bitacoraDAO.registrar(conn, uid, "SEGREGACION_VIOLADA", "Intento de auto-aprobación en orden #" + idOrden);
            return new RespuestaServidor(false, HTTP_FORBIDDEN, "Prohibido aprobar o rechazar sus propias solicitudes", null);
        }
        if (!"PENDIENTE".equals(orden.getEstado())) {
            return new RespuestaServidor(false, HTTP_CONFLICT, "La orden ya fue resuelta anteriormente", null);
        }

        UsuarioDAO.UsuarioRecord u = usuarioDAO.buscarPorId(conn, uid);
        String correoDestino = (u != null) ? u.secretoMfa : null;
        boolean smtpActivo = enviarCodigoMfa("auth:" + username, correoDestino);
        bitacoraDAO.registrar(conn, uid, "MFA_AUTORIZACION", "MFA de aprobación generado para " + username);
        String mensajeMfa = smtpActivo
                ? "Código MFA de autorización enviado a su correo registrado."
                : "Código MFA de autorización generado.";
        return new RespuestaServidor(true, HTTP_OK, mensajeMfa, null);
    }

    private RespuestaServidor manejarResolverOrden(Connection conn, String token, String payloadJson)
            throws SQLException, GeneralSecurityException {
        ResultadoAuth auth = autenticarYAutorizar(conn, token, "intentó resolver orden", "AUTORIZADOR");
        if (auth.error != null) {
            return auth.error;
        }
        int uid = auth.claims.get("uid").getAsInt();
        String username = auth.claims.get("sub").getAsString();
        JsonObject req = parsearJsonObjeto(payloadJson);
        int idOrden = obtenerEnteroObligatorio(req, "idOrden");
        String decision = obtenerTextoObligatorio(req, "decision").trim().toUpperCase();
        String firmaAutorizador = obtenerTextoObligatorio(req, "firmaAutorizador");
        String codigoMfa = req.has("codigoMfa") && !req.get("codigoMfa").isJsonNull() ? req.get("codigoMfa").getAsString() : "";

        if (!"APROBADA".equals(decision) && !"RECHAZADA".equals(decision)) {
            return new RespuestaServidor(false, HTTP_BAD_REQUEST, "Decisión inválida", null);
        }

        ResultadoOrden resOrden = obtenerOrdenVerificada(conn, idOrden, uid);
        if (resOrden.error != null) {
            return resOrden.error;
        }
        OrdenDTO orden = resOrden.orden;
        if (orden.getIdSolicitante() == uid) {
            bitacoraDAO.registrar(conn, uid, "SEGREGACION_VIOLADA", "Intento de auto-aprobación en orden #" + idOrden);
            return new RespuestaServidor(false, HTTP_FORBIDDEN, "Prohibido aprobar o rechazar sus propias solicitudes", null);
        }
        if (!"PENDIENTE".equals(orden.getEstado())) {
            return new RespuestaServidor(false, HTTP_CONFLICT, "La orden ya fue resuelta anteriormente", null);
        }

        codigoMfa = Validador.validarCodigoMfa(codigoMfa);
        if (!gestorMFA.validarCodigo("auth:" + username, codigoMfa)) {
            bitacoraDAO.registrar(conn, uid, "MFA_AUTORIZACION_FALLIDO",
                    "MFA inválido al resolver (" + decision + ") orden #" + idOrden);
            return new RespuestaServidor(false, HTTP_UNAUTHORIZED, "Código MFA inválido o expirado", null);
        }

        PublicKey pubSolicitante = obtenerLlavePublica(conn, orden.getNombreSolicitante(), orden.getIdSolicitante());
        if (!FirmaDigitalUtil.verificarRSA(orden.obtenerCadenaFirmaSolicitante(), orden.getFirmaSolicitante(), pubSolicitante)) {
            bitacoraDAO.registrar(conn, uid, "FIRMA_SOLICITANTE_ALTERADA",
                    "Integridad/autenticidad fallida en firma del solicitante para orden #" + idOrden);
            return new RespuestaServidor(false, HTTP_FORBIDDEN,
                    "ALERTA DE SEGURIDAD: La firma digital del solicitante no es válida o los datos fueron alterados.", null);
        }

        PublicKey pubAutorizador = obtenerLlavePublica(conn, username, uid);
        if (!FirmaDigitalUtil.verificarRSA(orden.obtenerCadenaFirmaAutorizador(decision), firmaAutorizador, pubAutorizador)) {
            bitacoraDAO.registrar(conn, uid, "FIRMA_AUTORIZADOR_INVALIDA", "Firma del autorizador inválida en orden #" + idOrden);
            return new RespuestaServidor(false, HTTP_FORBIDDEN, "Firma digital del autorizador inválida", null);
        }

        conn.setAutoCommit(false);
        try {
            ordenDAO.resolverOrden(conn, idOrden, uid, decision, firmaAutorizador);
            conn.commit();
        } catch (SQLException ex) {
            conn.rollback();
            throw ex;
        } finally {
            conn.setAutoCommit(true);
        }

        bitacoraDAO.registrar(conn, uid, "ORDEN_" + decision, "Orden #" + idOrden + " marcada como " + decision);
        return new RespuestaServidor(true, HTTP_OK, "Orden #" + idOrden + " " + decision + " con firma digital", null);
    }

    private RespuestaServidor manejarAuditarBitacora(Connection conn, String token)
            throws SQLException, GeneralSecurityException {
        ResultadoAuth auth = autenticarYAutorizar(conn, token, "intentó auditar bitácora", "AUDITOR");
        if (auth.error != null) {
            return auth.error;
        }
        List<RegistroBitacoraDTO> registros = bitacoraDAO.listarTodos(conn);
        bitacoraDAO.registrar(conn, auth.claims.get("uid").getAsInt(), "CONSULTA_BITACORA",
                "Auditor consultó " + registros.size() + " registros de bitácora");
        return new RespuestaServidor(true, HTTP_OK, "Bitácora obtenida", GSON.toJson(registros));
    }

    private PublicKey obtenerLlavePublica(Connection conn, String username, int idUsuario)
            throws SQLException, GeneralSecurityException {
        UsuarioDAO.UsuarioRecord usuario = usuarioDAO.buscarPorId(conn, idUsuario);
        if (usuario != null && usuario.llavePublica != null && !usuario.llavePublica.trim().isEmpty()) {
            return CifradoHibridoUtil.cargarLlavePublica(usuario.llavePublica);
        }
        PublicKey desdeProps = config.getLlavePublicaUsuario(username);
        if (desdeProps != null) {
            return desdeProps;
        }
        throw new IllegalStateException("Llave pública no encontrada para el usuario");
    }

    private ResultadoAuth autenticarYAutorizar(Connection conn, String token, String contextoAccion, String... rolesPermitidos)
            throws SQLException, GeneralSecurityException {
        JsonObject claims = gestorTokens.validarYExtraerPayload(token, conn);
        if (claims == null) {
            bitacoraDAO.registrar(conn, null, "TOKEN_INVALIDO",
                    "Token JWT inválido, expirado o revocado (" + contextoAccion + ")");
            return new ResultadoAuth(null, new RespuestaServidor(false, HTTP_UNAUTHORIZED, "Token inválido o revocado", null));
        }
        String rol = claims.get("role").getAsString();
        if (!Arrays.asList(rolesPermitidos).contains(rol)) {
            bitacoraDAO.registrar(conn, claims.get("uid").getAsInt(), "ACCESO_DENEGADO", "Rol " + rol + " " + contextoAccion);
            return new ResultadoAuth(null, new RespuestaServidor(false, HTTP_FORBIDDEN, "Rol no autorizado para esta operación", null));
        }
        return new ResultadoAuth(claims, null);
    }

    private ResultadoOrden obtenerOrdenVerificada(Connection conn, int idOrden, int uid)
            throws SQLException, GeneralSecurityException {
        OrdenDTO orden;
        try {
            orden = ordenDAO.obtenerOrdenPorId(conn, idOrden, config.getAesReposoKey());
        } catch (GeneralSecurityException | IllegalArgumentException ex) {
            bitacoraDAO.registrar(conn, uid, "INTEGRIDAD_ORDEN_ALTERADA",
                    "Error de descifrado en datos almacenados de orden #" + idOrden);
            return new ResultadoOrden(null, new RespuestaServidor(false, HTTP_FORBIDDEN,
                    "ALERTA DE SEGURIDAD: Los datos cifrados de la orden fueron alterados.", null));
        }
        if (orden == null) {
            return new ResultadoOrden(null, new RespuestaServidor(false, HTTP_NOT_FOUND, "Orden no encontrada", null));
        }
        return new ResultadoOrden(orden, null);
    }

    private boolean enviarCodigoMfa(String claveMfa, String correoDestino) {
        boolean smtpActivo = config.isSmtpHabilitado();
        String codigo = gestorMFA.generarCodigo(claveMfa, config.isMfaMostrarEnConsola());
        if (correoDestino != null) {
            emailService.enviarCorreoMfaAsync(correoDestino, codigo);
        }
        return smtpActivo;
    }

    private JsonObject parsearJsonObjeto(String payloadJson) {
        if (payloadJson == null || payloadJson.trim().isEmpty()) {
            throw new IllegalArgumentException("Solicitud vacía.");
        }
        JsonElement elemento = JsonParser.parseString(payloadJson);
        if (!elemento.isJsonObject()) {
            throw new IllegalArgumentException("Formato de solicitud inválido.");
        }
        return elemento.getAsJsonObject();
    }

    private String obtenerTextoObligatorio(JsonObject objeto, String campo) {
        if (!objeto.has(campo) || objeto.get(campo).isJsonNull() || !objeto.get(campo).isJsonPrimitive()) {
            throw new IllegalArgumentException("Campo obligatorio faltante: " + campo);
        }
        return objeto.get(campo).getAsString();
    }

    private int obtenerEnteroObligatorio(JsonObject objeto, String campo) {
        if (!objeto.has(campo) || objeto.get(campo).isJsonNull() || !objeto.get(campo).isJsonPrimitive()) {
            throw new IllegalArgumentException("Campo numérico inválido: " + campo);
        }
        try {
            return objeto.get(campo).getAsInt();
        } catch (NumberFormatException | UnsupportedOperationException ex) {
            throw new IllegalArgumentException("Campo numérico inválido: " + campo);
        }
    }

    private static final class ResultadoAuth {
        private final JsonObject claims;
        private final RespuestaServidor error;

        private ResultadoAuth(JsonObject claims, RespuestaServidor error) {
            this.claims = claims;
            this.error = error;
        }
    }

    private static final class ResultadoOrden {
        private final OrdenDTO orden;
        private final RespuestaServidor error;

        private ResultadoOrden(OrdenDTO orden, RespuestaServidor error) {
            this.orden = orden;
            this.error = error;
        }
    }
}
