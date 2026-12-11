package securevault.servidor.core;

import com.google.gson.Gson;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;
import com.google.gson.JsonSyntaxException;
import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.sql.Connection;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import securevault.servidor.dao.BitacoraDAO;
import securevault.servidor.dao.OrdenDAO;
import securevault.servidor.dao.UsuarioDAO;
import securevault.servidor.dominio.ListaDocumentos;
import securevault.servidor.dominio.MontoPositivo;
import securevault.servidor.dominio.TextoSeguro;
import securevault.servidor.modelo.DocumentoDTO;
import securevault.servidor.modelo.OrdenDTO;
import securevault.servidor.modelo.PaqueteProxy;
import securevault.servidor.modelo.PeticionCliente;
import securevault.servidor.modelo.RegistroBitacoraDTO;
import securevault.servidor.modelo.RespuestaServidor;
import securevault.servidor.modelo.SobreHibrido;
import securevault.servidor.seguridad.AntiReplayCache;
import securevault.servidor.seguridad.CifradoHibridoUtil;
import securevault.servidor.seguridad.EmailService;
import securevault.servidor.seguridad.FirmaDigitalUtil;
import securevault.servidor.seguridad.GestorMFA;
import securevault.servidor.seguridad.GestorTokens;
import securevault.servidor.seguridad.HashPassword;
import securevault.servidor.seguridad.ReadOnceUtil;
import securevault.servidor.seguridad.Validador;

/**
 * Servidor Central (SecureVault-Core).
 * Verifica autenticación M2M del Proxy (PSK/HMAC), descifra sobres híbridos,
 * valida JWT, primitivas de dominio, firmas digitales RSA y registra bitácora encadenada.
 */
public class ServidorMain {

    private static final int TIMEOUT_SOCKET_MS = 10000;
    private static final int MAX_TRAMA_BYTES = 12 * 1024 * 1024;
    private static final long VENTANA_ANTI_REPLAY_MS = 60_000L;
    private static final Gson GSON = new Gson();

    private final ConfigServidor config;
    private final ConexionBD conexionBD;
    private final GestorTokens gestorTokens;
    private final GestorMFA gestorMFA = new GestorMFA();
    private final AntiReplayCache antiReplayCache = new AntiReplayCache(VENTANA_ANTI_REPLAY_MS);
    private final EmailService emailService;
    private final UsuarioDAO usuarioDAO = new UsuarioDAO();
    private final OrdenDAO ordenDAO = new OrdenDAO();
    private final BitacoraDAO bitacoraDAO = new BitacoraDAO();
    private final PrivateKey llavePrivadaServidor;

    public ServidorMain() throws Exception {
        this.config = new ConfigServidor();
        this.conexionBD = new ConexionBD();
        this.gestorTokens = new GestorTokens(config.getJwtSecret(), config.getJwtExpiracionMinutos());
        this.emailService = new EmailService(config);
        this.llavePrivadaServidor = config.getLlavePrivadaServidor();
    }

    public static void main(String[] args) {
        try {
            new ServidorMain().iniciar();
        } catch (Exception e) {
            System.err.println("[SERVIDOR] Error fatal al iniciar: " + e.getMessage());
            e.printStackTrace();
        }
    }

    public void iniciar() throws Exception {
        int puerto = config.getPuerto();
        String hostBind = config.getHostBind();
        InetAddress bindAddr = InetAddress.getByName(hostBind);
        ExecutorService pool = Executors.newFixedThreadPool(16);
        System.out.println("[SERVIDOR] SecureVault-Core escuchando en " + bindAddr.getHostAddress() + ":" + puerto);
        try (ServerSocket serverSocket = new ServerSocket(puerto, 50, bindAddr)) {
            while (true) {
                Socket socket = serverSocket.accept();
                pool.submit(() -> atenderConexion(socket));
            }
        }
    }

    private void atenderConexion(Socket socketCliente) {
        try (Socket socket = configurarTimeout(socketCliente);
             PrintWriter escritor = new PrintWriter(
                     new OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8), true)) {

            String linea = leerLineaConLimiteSeguro(socket, escritor);
            if (linea == null || linea.trim().isEmpty()) {
                return;
            }

            PaqueteProxy paquete = parsearYValidarPaqueteProxy(linea, socket, escritor);
            if (paquete == null) {
                return;
            }

            PeticionCliente peticion = descifrarPeticion(paquete, escritor);
            if (peticion == null) {
                return;
            }

            RespuestaServidor respuesta = evaluarYProcesar(peticion);
            enviarRespuesta(respuesta, peticion.claveRespuestaAes, escritor);
        } catch (Exception ex) {
            System.err.println("[SERVIDOR] Error procesando conexión: " + ex.getMessage());
        }
    }

    private Socket configurarTimeout(Socket socket) throws IOException {
        socket.setSoTimeout(TIMEOUT_SOCKET_MS);
        return socket;
    }

    private String leerLineaConLimiteSeguro(Socket socket, PrintWriter escritor) throws IOException {
        try {
            return leerLineaConLimite(socket.getInputStream(), MAX_TRAMA_BYTES);
        } catch (IllegalStateException ex) {
            escritor.println(GSON.toJson(new RespuestaServidor(false, 413, "Tamaño máximo de trama excedido", null)));
            return null;
        }
    }

    private PaqueteProxy parsearYValidarPaqueteProxy(String linea, Socket socket, PrintWriter escritor) throws Exception {
        PaqueteProxy paquete;
        try {
            paquete = GSON.fromJson(linea, PaqueteProxy.class);
        } catch (JsonSyntaxException ex) {
            escritor.println(GSON.toJson(new RespuestaServidor(false, 400, "Paquete M2M malformado", null)));
            return null;
        }

        if (paquete == null || paquete.accessKeyId == null || paquete.sobreJson == null
                || paquete.hmac == null || paquete.nonce == null) {
            escritor.println(GSON.toJson(new RespuestaServidor(false, 400, "Paquete M2M malformado", null)));
            return null;
        }

        if (!config.getProxyAccessKeyId().equals(paquete.accessKeyId)
                || !FirmaDigitalUtil.verificarHmacHex(paquete.obtenerCadenaFirma(), config.getProxyPsk(), paquete.hmac)) {
            System.out.println("[SERVIDOR] ALERTA: Conexión rechazada por HMAC M2M inválido desde " + socket.getInetAddress());
            escritor.println(GSON.toJson(new RespuestaServidor(false, 403, "Autenticación M2M del Proxy inválida", null)));
            return null;
        }

        if (!antiReplayCache.validarYRegistrar(paquete.timestamp, "m2m:" + paquete.nonce)) {
            System.out.println("[SERVIDOR] ALERTA: Paquete M2M expirado o repetido (Replay) desde " + socket.getInetAddress());
            escritor.println(GSON.toJson(new RespuestaServidor(false, 403, "Paquete M2M expirado o repetido", null)));
            return null;
        }
        return paquete;
    }

    private PeticionCliente descifrarPeticion(PaqueteProxy paquete, PrintWriter escritor) {
        try {
            SobreHibrido sobre = GSON.fromJson(paquete.sobreJson, SobreHibrido.class);
            if (sobre == null || sobre.llaveAesCifrada == null || sobre.iv == null || sobre.datosCifrados == null) {
                escritor.println(GSON.toJson(new RespuestaServidor(false, 400, "Sobre híbrido inválido", null)));
                return null;
            }
            String peticionJson = CifradoHibridoUtil.descifrarHibrido(
                    sobre.llaveAesCifrada, sobre.iv, sobre.datosCifrados, llavePrivadaServidor);
            PeticionCliente peticion = GSON.fromJson(peticionJson, PeticionCliente.class);
            if (peticion == null) {
                escritor.println(GSON.toJson(new RespuestaServidor(false, 400, "Petición vacía", null)));
                return null;
            }
            return peticion;
        } catch (Exception ex) {
            escritor.println(GSON.toJson(new RespuestaServidor(false, 400, "No se pudo descifrar o interpretar la petición", null)));
            return null;
        }
    }

    private RespuestaServidor evaluarYProcesar(PeticionCliente peticion) {
        if (!antiReplayCache.validarYRegistrar(peticion.timestamp, "cli:" + peticion.nonce)) {
            System.out.println("[SERVIDOR] ALERTA: Petición de cliente expirada o repetida (Anti-Replay).");
            return new RespuestaServidor(false, 403, "Petición expirada o repetida (Anti-Replay)", null);
        }
        return procesarPeticion(peticion);
    }

    private void enviarRespuesta(RespuestaServidor respuesta, String claveRespuestaAes, PrintWriter escritor) throws Exception {
        String respuestaJson = GSON.toJson(respuesta);
        if (claveRespuestaAes != null && !claveRespuestaAes.isEmpty()) {
            SobreHibrido sobreRespuesta = cifrarRespuestaAes(respuestaJson, claveRespuestaAes);
            escritor.println(GSON.toJson(sobreRespuesta));
        } else {
            escritor.println(respuestaJson);
        }
    }

    private String leerLineaConLimite(InputStream flujoEntrada, int maxBytes) throws IOException {
        BufferedInputStream entradaBuffer = new BufferedInputStream(flujoEntrada, 8192);
        ByteArrayOutputStream bufferSalida = new ByteArrayOutputStream();
        int totalBytes = 0;
        int byteLeido;
        while ((byteLeido = entradaBuffer.read()) != -1) {
            if (byteLeido == '\n') {
                break;
            }
            if (byteLeido == '\r') {
                continue;
            }
            totalBytes++;
            if (totalBytes > maxBytes) {
                throw new IllegalStateException("Trama excede el tamaño máximo permitido");
            }
            bufferSalida.write(byteLeido);
        }
        return new String(bufferSalida.toByteArray(), StandardCharsets.UTF_8);
    }

    private SobreHibrido cifrarRespuestaAes(String jsonPlano, String aesB64) throws Exception {
        byte[] aesBytes = Base64.getDecoder().decode(aesB64);
        byte[] iv = new byte[16];
        new SecureRandom().nextBytes(iv);
        try {
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(aesBytes, "AES"), new IvParameterSpec(iv));
            byte[] cifrado = cipher.doFinal(jsonPlano.getBytes(StandardCharsets.UTF_8));
            return new SobreHibrido(null, Base64.getEncoder().encodeToString(iv), Base64.getEncoder().encodeToString(cifrado));
        } finally {
            ReadOnceUtil.limpiar(aesBytes);
            ReadOnceUtil.limpiar(iv);
        }
    }

    private RespuestaServidor procesarPeticion(PeticionCliente peticion) {
        if (peticion == null || peticion.accion == null) {
            return new RespuestaServidor(false, 400, "Acción no especificada", null);
        }
        try (Connection conn = conexionBD.obtenerConexion()) {
            switch (peticion.accion) {
                case "LOGIN":
                    return manejarLogin(conn, peticion.payloadJson);
                case "VERIFICAR_MFA":
                    return manejarVerificarMfa(conn, peticion.payloadJson);
                case "LOGOUT":
                    return manejarLogout(conn, peticion.token);
                case "CREAR_ORDEN":
                    return manejarCrearOrden(conn, peticion.token, peticion.payloadJson);
                case "LISTAR_ORDENES":
                    return manejarListarOrdenes(conn, peticion.token);
                case "OBTENER_DOCUMENTOS":
                    return manejarObtenerDocumentos(conn, peticion.token, peticion.payloadJson);
                case "SOLICITAR_MFA_AUTORIZACION":
                    return manejarSolicitarMfaAutorizacion(conn, peticion.token);
                case "RESOLVER_ORDEN":
                    return manejarResolverOrden(conn, peticion.token, peticion.payloadJson);
                case "AUDITAR_BITACORA":
                    return manejarAuditarBitacora(conn, peticion.token);
                default:
                    return new RespuestaServidor(false, 400, "Acción desconocida: " + peticion.accion, null);
            }
        } catch (IllegalArgumentException e) {
            String mensaje = e.getMessage() != null ? e.getMessage() : "Solicitud inválida.";
            return new RespuestaServidor(false, 400, mensaje, null);
        } catch (JsonParseException | IllegalStateException e) {
            return new RespuestaServidor(false, 400, "Formato de datos inválido.", null);
        } catch (Exception e) {
            System.err.println("[SERVIDOR] Error en acción " + peticion.accion + ": " + e.getMessage());
            return new RespuestaServidor(false, 500, "Error interno del servidor.", null);
        }
    }

    private RespuestaServidor manejarLogin(Connection conn, String payloadJson) throws Exception {
        JsonObject req = parsearJsonObjeto(payloadJson);
        String usuario = Validador.validarUsuario(obtenerTextoObligatorio(req, "usuario"));
        char[] passwordChars = obtenerTextoObligatorio(req, "password").toCharArray();
        try {
            try {
                Validador.validarPassword(passwordChars);
            } catch (IllegalArgumentException ex) {
                return new RespuestaServidor(false, 401, "Credenciales inválidas", null);
            }
            UsuarioDAO.UsuarioRecord u = usuarioDAO.buscarPorUsuario(conn, usuario);
            if (u == null || !u.activo) {
                bitacoraDAO.registrar(conn, null, "LOGIN_FALLIDO", "Intento con usuario inexistente o inactivo: " + usuario);
                return new RespuestaServidor(false, 401, "Credenciales inválidas", null);
            }
            if (u.intentosFallidos >= 5) {
                bitacoraDAO.registrar(conn, u.idUsuario, "CUENTA_BLOQUEADA", "Cuenta bloqueada por intentos fallidos");
                return new RespuestaServidor(false, 403, "Cuenta bloqueada por múltiples intentos fallidos", null);
            }
            if (!HashPassword.verificar(passwordChars, u.salt, u.hashPassword)) {
                usuarioDAO.incrementarIntentosFallidos(conn, u.idUsuario);
                bitacoraDAO.registrar(conn, u.idUsuario, "LOGIN_FALLIDO", "Contraseña incorrecta para " + usuario);
                return new RespuestaServidor(false, 401, "Credenciales inválidas", null);
            }

            boolean smtpActivo = config.isSmtpHabilitado();
            String codigo = gestorMFA.generarCodigo("login:" + usuario, !smtpActivo);
            emailService.enviarCorreoMfaAsync(u.secretoMfa, codigo);
            bitacoraDAO.registrar(conn, u.idUsuario, "MFA_SOLICITADO", "Código MFA generado para " + usuario);
            JsonObject resp = new JsonObject();
            resp.addProperty("mfaRequerido", true);
            String mensajeMfa = smtpActivo
                    ? "Código MFA enviado a su correo registrado."
                    : "Código MFA generado en consola del servidor para pruebas.";
            resp.addProperty("mensaje", mensajeMfa);
            return new RespuestaServidor(true, 200, "MFA requerido", resp.toString());
        } finally {
            ReadOnceUtil.limpiar(passwordChars);
        }
    }

    private RespuestaServidor manejarVerificarMfa(Connection conn, String payloadJson) throws Exception {
        JsonObject req = parsearJsonObjeto(payloadJson);
        String usuario = Validador.validarUsuario(obtenerTextoObligatorio(req, "usuario"));
        String codigo = Validador.validarCodigoMfa(obtenerTextoObligatorio(req, "codigo"));

        UsuarioDAO.UsuarioRecord u = usuarioDAO.buscarPorUsuario(conn, usuario);
        if (u == null || !u.activo) {
            return new RespuestaServidor(false, 401, "Usuario inválido", null);
        }
        if (!gestorMFA.validarCodigo("login:" + usuario, codigo)) {
            bitacoraDAO.registrar(conn, u.idUsuario, "MFA_FALLIDO", "Código MFA inválido o expirado para " + usuario);
            return new RespuestaServidor(false, 401, "Código MFA inválido o expirado", null);
        }

        usuarioDAO.resetearIntentosFallidos(conn, u.idUsuario);
        String token = gestorTokens.generarToken(u.idUsuario, u.usuario, u.rol);
        bitacoraDAO.registrar(conn, u.idUsuario, "LOGIN_EXITOSO", "Sesión iniciada con rol " + u.rol);

        JsonObject resp = new JsonObject();
        resp.addProperty("token", token);
        resp.addProperty("idUsuario", u.idUsuario);
        resp.addProperty("usuario", u.usuario);
        resp.addProperty("rol", u.rol);
        return new RespuestaServidor(true, 200, "Autenticación completa", resp.toString());
    }

    private RespuestaServidor manejarLogout(Connection conn, String token) throws Exception {
        JsonObject claims = gestorTokens.validarYExtraerPayload(token, conn);
        if (claims == null) {
            return new RespuestaServidor(false, 401, "Token inválido", null);
        }
        gestorTokens.revocarToken(token, conn);
        bitacoraDAO.registrar(conn, claims.get("uid").getAsInt(), "LOGOUT", "Token revocado al cerrar sesión");
        return new RespuestaServidor(true, 200, "Sesión cerrada", null);
    }

    private RespuestaServidor manejarCrearOrden(Connection conn, String token, String payloadJson) throws Exception {
        JsonObject claims = gestorTokens.validarYExtraerPayload(token, conn);
        if (claims == null) {
            return new RespuestaServidor(false, 401, "Token inválido o revocado", null);
        }
        String rol = claims.get("role").getAsString();
        if (!"OPERADOR".equals(rol)) {
            bitacoraDAO.registrar(conn, claims.get("uid").getAsInt(), "ACCESO_DENEGADO", "Rol " + rol + " intentó crear orden");
            return new RespuestaServidor(false, 403, "Solo un OPERADOR puede registrar órdenes", null);
        }

        int uid = claims.get("uid").getAsInt();
        String username = claims.get("sub").getAsString();
        OrdenDTO ordenReq = GSON.fromJson(payloadJson, OrdenDTO.class);
        if (ordenReq == null) {
            return new RespuestaServidor(false, 400, "Datos de orden vacíos", null);
        }

        MontoPositivo monto = new MontoPositivo(ordenReq.monto);
        TextoSeguro beneficiario = new TextoSeguro(ordenReq.beneficiario, "Beneficiario", 2, 120);
        TextoSeguro descripcion = new TextoSeguro(ordenReq.descripcion, "Descripción", 4, 400);
        ListaDocumentos docs = new ListaDocumentos(ordenReq.documentos);

        // Normalizamos valores validados para verificar exactamente la cadena canónica firmada
        ordenReq.idSolicitante = uid;
        ordenReq.monto = monto.getValorFormateado();
        ordenReq.beneficiario = beneficiario.getValor();
        ordenReq.descripcion = descripcion.getValor();

        PublicKey pubSolicitante = obtenerLlavePublica(conn, username, uid);
        if (!FirmaDigitalUtil.verificarRSA(ordenReq.obtenerCadenaFirmaSolicitante(), ordenReq.firmaSolicitante, pubSolicitante)) {
            bitacoraDAO.registrar(conn, uid, "FIRMA_INVALIDA", "Firma digital del solicitante inválida al crear orden");
            return new RespuestaServidor(false, 403, "Firma digital del solicitante inválida (No Repudio fallido)", null);
        }

        int idOrdenGenerado;
        conn.setAutoCommit(false);
        try {
            idOrdenGenerado = ordenDAO.crearOrden(conn, uid, monto, beneficiario, descripcion,
                    ordenReq.firmaSolicitante, docs, config.getAesReposoKey());
            conn.commit();
        } catch (Exception ex) {
            conn.rollback();
            throw ex;
        } finally {
            conn.setAutoCommit(true);
        }

        bitacoraDAO.registrar(conn, uid, "CREAR_ORDEN",
                "Orden #" + idOrdenGenerado + " creada por $" + monto.getValorFormateado() + " con " + docs.getDocumentos().size() + " documentos");

        JsonObject resp = new JsonObject();
        resp.addProperty("idOrden", idOrdenGenerado);
        return new RespuestaServidor(true, 200, "Orden #" + idOrdenGenerado + " registrada y firmada correctamente", resp.toString());
    }

    private RespuestaServidor manejarListarOrdenes(Connection conn, String token) throws Exception {
        JsonObject claims = gestorTokens.validarYExtraerPayload(token, conn);
        if (claims == null) {
            return new RespuestaServidor(false, 401, "Token inválido o revocado", null);
        }
        int uid = claims.get("uid").getAsInt();
        String rol = claims.get("role").getAsString();
        if (!"OPERADOR".equals(rol) && !"AUTORIZADOR".equals(rol)) {
            bitacoraDAO.registrar(conn, uid, "ACCESO_DENEGADO", "Rol " + rol + " intentó listar órdenes");
            return new RespuestaServidor(false, 403, "Rol no autorizado para consultar órdenes", null);
        }
        List<OrdenDTO> ordenes = ordenDAO.listarOrdenes(conn, rol, uid, config.getAesReposoKey());
        return new RespuestaServidor(true, 200, "Órdenes consultadas", GSON.toJson(ordenes));
    }

    private RespuestaServidor manejarObtenerDocumentos(Connection conn, String token, String payloadJson) throws Exception {
        JsonObject claims = gestorTokens.validarYExtraerPayload(token, conn);
        if (claims == null) {
            return new RespuestaServidor(false, 401, "Token inválido o revocado", null);
        }
        int uid = claims.get("uid").getAsInt();
        String rol = claims.get("role").getAsString();
        JsonObject req = parsearJsonObjeto(payloadJson);
        int idOrden = obtenerEnteroObligatorio(req, "idOrden");

        OrdenDTO orden;
        try {
            orden = ordenDAO.obtenerOrdenPorId(conn, idOrden, config.getAesReposoKey());
        } catch (java.security.GeneralSecurityException | IllegalArgumentException ex) {
            bitacoraDAO.registrar(conn, uid, "INTEGRIDAD_ORDEN_ALTERADA",
                    "Error de descifrado en datos almacenados de orden #" + idOrden);
            return new RespuestaServidor(false, 403,
                    "ALERTA DE SEGURIDAD: Los datos cifrados de la orden fueron alterados.", null);
        }
        if (orden == null) {
            return new RespuestaServidor(false, 404, "Orden no encontrada", null);
        }
        if ("OPERADOR".equals(rol) && orden.idSolicitante != uid) {
            return new RespuestaServidor(false, 403, "No tiene permiso para ver documentos de otra orden", null);
        }
        if (!"OPERADOR".equals(rol) && !"AUTORIZADOR".equals(rol)) {
            return new RespuestaServidor(false, 403, "Rol no autorizado para descargar documentos", null);
        }

        List<DocumentoDTO> docs = ordenDAO.obtenerDocumentos(conn, idOrden);
        return new RespuestaServidor(true, 200, "Documentos obtenidos", GSON.toJson(docs));
    }

    private RespuestaServidor manejarSolicitarMfaAutorizacion(Connection conn, String token) throws Exception {
        JsonObject claims = gestorTokens.validarYExtraerPayload(token, conn);
        if (claims == null) {
            return new RespuestaServidor(false, 401, "Token inválido", null);
        }
        if (!"AUTORIZADOR".equals(claims.get("role").getAsString())) {
            return new RespuestaServidor(false, 403, "Solo el AUTORIZADOR puede solicitar MFA de aprobación", null);
        }
        int uid = claims.get("uid").getAsInt();
        String username = claims.get("sub").getAsString();
        boolean smtpActivo = config.isSmtpHabilitado();
        String codigo = gestorMFA.generarCodigo("auth:" + username, !smtpActivo);
        UsuarioDAO.UsuarioRecord u = usuarioDAO.buscarPorId(conn, uid);
        if (u != null) {
            emailService.enviarCorreoMfaAsync(u.secretoMfa, codigo);
        }
        bitacoraDAO.registrar(conn, uid, "MFA_AUTORIZACION", "MFA de aprobación generado para " + username);
        String mensajeMfa = smtpActivo
                ? "Código MFA de autorización enviado a su correo registrado."
                : "Código MFA de autorización generado en consola del servidor.";
        return new RespuestaServidor(true, 200, mensajeMfa, null);
    }

    private RespuestaServidor manejarResolverOrden(Connection conn, String token, String payloadJson) throws Exception {
        JsonObject claims = gestorTokens.validarYExtraerPayload(token, conn);
        if (claims == null) {
            return new RespuestaServidor(false, 401, "Token inválido o revocado", null);
        }
        String rol = claims.get("role").getAsString();
        if (!"AUTORIZADOR".equals(rol)) {
            bitacoraDAO.registrar(conn, claims.get("uid").getAsInt(), "ACCESO_DENEGADO", "Rol " + rol + " intentó resolver orden");
            return new RespuestaServidor(false, 403, "Solo un AUTORIZADOR puede aprobar o rechazar órdenes", null);
        }

        int uid = claims.get("uid").getAsInt();
        String username = claims.get("sub").getAsString();
        JsonObject req = parsearJsonObjeto(payloadJson);
        int idOrden = obtenerEnteroObligatorio(req, "idOrden");
        String decision = obtenerTextoObligatorio(req, "decision").trim().toUpperCase();
        String firmaAutorizador = obtenerTextoObligatorio(req, "firmaAutorizador");
        String codigoMfa = req.has("codigoMfa") && !req.get("codigoMfa").isJsonNull() ? req.get("codigoMfa").getAsString() : "";

        if (!"APROBADA".equals(decision) && !"RECHAZADA".equals(decision)) {
            return new RespuestaServidor(false, 400, "Decisión inválida", null);
        }

        OrdenDTO orden;
        try {
            orden = ordenDAO.obtenerOrdenPorId(conn, idOrden, config.getAesReposoKey());
        } catch (java.security.GeneralSecurityException | IllegalArgumentException ex) {
            bitacoraDAO.registrar(conn, uid, "INTEGRIDAD_ORDEN_ALTERADA",
                    "Error de descifrado en datos almacenados de orden #" + idOrden);
            return new RespuestaServidor(false, 403,
                    "ALERTA DE SEGURIDAD: Los datos cifrados de la orden fueron alterados.", null);
        }
        if (orden == null) {
            return new RespuestaServidor(false, 404, "Orden no encontrada", null);
        }
        if (orden.idSolicitante == uid) {
            bitacoraDAO.registrar(conn, uid, "SEGREGACION_VIOLADA", "Intento de auto-aprobación en orden #" + idOrden);
            return new RespuestaServidor(false, 403, "Prohibido aprobar o rechazar sus propias solicitudes", null);
        }
        if (!"PENDIENTE".equals(orden.estado)) {
            return new RespuestaServidor(false, 409, "La orden ya fue resuelta anteriormente", null);
        }

        codigoMfa = Validador.validarCodigoMfa(codigoMfa);
        if (!gestorMFA.validarCodigo("auth:" + username, codigoMfa)) {
            bitacoraDAO.registrar(conn, uid, "MFA_AUTORIZACION_FALLIDO",
                    "MFA inválido al resolver (" + decision + ") orden #" + idOrden);
            return new RespuestaServidor(false, 401, "Código MFA inválido o expirado", null);
        }

        // Se verifica integridad y autenticidad de la firma del solicitante tanto al aprobar como al rechazar
        PublicKey pubSolicitante = obtenerLlavePublica(conn, orden.nombreSolicitante, orden.idSolicitante);
        if (!FirmaDigitalUtil.verificarRSA(orden.obtenerCadenaFirmaSolicitante(), orden.firmaSolicitante, pubSolicitante)) {
            bitacoraDAO.registrar(conn, uid, "FIRMA_SOLICITANTE_ALTERADA",
                    "Integridad/autenticidad fallida en firma del solicitante para orden #" + idOrden);
            return new RespuestaServidor(false, 403,
                    "ALERTA DE SEGURIDAD: La firma digital del solicitante no es válida o los datos fueron alterados.", null);
        }

        PublicKey pubAutorizador = obtenerLlavePublica(conn, username, uid);
        if (!FirmaDigitalUtil.verificarRSA(orden.obtenerCadenaFirmaAutorizador(decision), firmaAutorizador, pubAutorizador)) {
            bitacoraDAO.registrar(conn, uid, "FIRMA_AUTORIZADOR_INVALIDA", "Firma del autorizador inválida en orden #" + idOrden);
            return new RespuestaServidor(false, 403, "Firma digital del autorizador inválida", null);
        }

        conn.setAutoCommit(false);
        try {
            ordenDAO.resolverOrden(conn, idOrden, uid, decision, firmaAutorizador);
            conn.commit();
        } catch (Exception ex) {
            conn.rollback();
            throw ex;
        } finally {
            conn.setAutoCommit(true);
        }

        bitacoraDAO.registrar(conn, uid, "ORDEN_" + decision, "Orden #" + idOrden + " marcada como " + decision);
        return new RespuestaServidor(true, 200, "Orden #" + idOrden + " " + decision + " con firma digital", null);
    }

    private RespuestaServidor manejarAuditarBitacora(Connection conn, String token) throws Exception {
        JsonObject claims = gestorTokens.validarYExtraerPayload(token, conn);
        if (claims == null) {
            return new RespuestaServidor(false, 401, "Token inválido o revocado", null);
        }
        String rol = claims.get("role").getAsString();
        if (!"AUDITOR".equals(rol)) {
            bitacoraDAO.registrar(conn, claims.get("uid").getAsInt(), "ACCESO_DENEGADO", "Rol " + rol + " intentó auditar bitácora");
            return new RespuestaServidor(false, 403, "Solo un AUDITOR puede consultar la bitácora", null);
        }
        List<RegistroBitacoraDTO> registros = bitacoraDAO.listarTodos(conn);
        bitacoraDAO.registrar(conn, claims.get("uid").getAsInt(), "CONSULTA_BITACORA",
                "Auditor consultó " + registros.size() + " registros de bitácora");
        return new RespuestaServidor(true, 200, "Bitácora obtenida", GSON.toJson(registros));
    }

    private PublicKey obtenerLlavePublica(Connection conn, String username, int idUsuario) throws Exception {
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
}
