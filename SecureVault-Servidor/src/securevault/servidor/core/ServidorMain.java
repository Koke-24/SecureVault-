package securevault.servidor.core;

import com.google.gson.Gson;
import com.google.gson.JsonParseException;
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
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import securevault.servidor.modelo.PaqueteProxy;
import securevault.servidor.modelo.PeticionCliente;
import securevault.servidor.modelo.RespuestaServidor;
import securevault.servidor.modelo.SobreHibrido;
import securevault.servidor.seguridad.AntiReplayCache;
import securevault.servidor.seguridad.CifradoHibridoUtil;
import securevault.servidor.seguridad.FirmaDigitalUtil;
import securevault.servidor.seguridad.ReadOnceUtil;

/**
 * Capa de transporte TCP/IP y verificación de seguridad perimetral M2M del Servidor Central.
 */
public class ServidorMain {

    private static final int TIMEOUT_SOCKET_MS = 10000;
    private static final int MAX_TRAMA_BYTES = 12 * 1024 * 1024;
    private static final long VENTANA_ANTI_REPLAY_MS = 60_000L;
    private static final int TAMANO_POOL_HILOS = 16;
    private static final int BACKLOG_SOCKET = 50;
    private static final int TAMANO_BUFFER_LECTURA = 8192;
    private static final int TAMANO_IV_AES = 16;
    private static final int HTTP_BAD_REQUEST = 400;
    private static final int HTTP_FORBIDDEN = 403;
    private static final int HTTP_PAYLOAD_TOO_LARGE = 413;
    private static final Gson GSON = new Gson();

    private final ConfigServidor config;
    private final DespachadorPeticiones despachador;
    private final AntiReplayCache antiReplayCache = new AntiReplayCache(VENTANA_ANTI_REPLAY_MS);
    private final PrivateKey llavePrivadaServidor;

    public ServidorMain() throws IOException, GeneralSecurityException {
        this.config = new ConfigServidor();
        this.despachador = new DespachadorPeticiones(this.config);
        this.llavePrivadaServidor = config.getLlavePrivadaServidor();
    }

    public static void main(String[] args) {
        try {
            new ServidorMain().iniciar();
        } catch (IOException | GeneralSecurityException | IllegalStateException ex) {
            System.err.println("[SERVIDOR] Error fatal al iniciar: " + ex.getMessage());
        }
    }

    public void iniciar() throws IOException {
        int puerto = config.getPuerto();
        InetAddress bindAddr = InetAddress.getByName(config.getHostBind());
        ExecutorService pool = Executors.newFixedThreadPool(TAMANO_POOL_HILOS);
        System.out.println("[SERVIDOR] SecureVault-Core escuchando en " + bindAddr.getHostAddress() + ":" + puerto);
        try (ServerSocket serverSocket = new ServerSocket(puerto, BACKLOG_SOCKET, bindAddr)) {
            while (true) {
                Socket socket = serverSocket.accept();
                pool.submit(() -> atenderConexion(socket));
            }
        } finally {
            pool.shutdown();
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
            enviarRespuesta(respuesta, peticion.getClaveRespuestaAes(), escritor);
        } catch (IOException | GeneralSecurityException | JsonParseException ex) {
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
            escritor.println(GSON.toJson(new RespuestaServidor(false, HTTP_PAYLOAD_TOO_LARGE, "Tamaño máximo de trama excedido", null)));
            return null;
        }
    }

    private PaqueteProxy parsearYValidarPaqueteProxy(String linea, Socket socket, PrintWriter escritor)
            throws GeneralSecurityException {
        PaqueteProxy paquete;
        try {
            paquete = GSON.fromJson(linea, PaqueteProxy.class);
        } catch (JsonSyntaxException ex) {
            escritor.println(GSON.toJson(new RespuestaServidor(false, HTTP_BAD_REQUEST, "Paquete M2M malformado", null)));
            return null;
        }

        if (paquete == null || paquete.getAccessKeyId() == null || paquete.getSobreJson() == null
                || paquete.getHmac() == null || paquete.getNonce() == null) {
            escritor.println(GSON.toJson(new RespuestaServidor(false, HTTP_BAD_REQUEST, "Paquete M2M malformado", null)));
            return null;
        }

        if (!config.getProxyAccessKeyId().equals(paquete.getAccessKeyId())
                || !FirmaDigitalUtil.verificarHmacHex(paquete.obtenerCadenaFirma(), config.getProxyPsk(), paquete.getHmac())) {
            System.out.println("[SERVIDOR] ALERTA: Conexión rechazada por HMAC M2M inválido desde " + socket.getInetAddress());
            escritor.println(GSON.toJson(new RespuestaServidor(false, HTTP_FORBIDDEN, "Autenticación M2M del Proxy inválida", null)));
            return null;
        }

        if (!antiReplayCache.validarYRegistrar(paquete.getTimestamp(), "proxy:" + paquete.getNonce())) {
            System.out.println("[SERVIDOR] ALERTA: Paquete de Proxy expirado o repetido desde " + socket.getInetAddress());
            escritor.println(GSON.toJson(new RespuestaServidor(false, HTTP_FORBIDDEN, "Paquete M2M expirado o repetido", null)));
            return null;
        }

        return paquete;
    }

    private PeticionCliente descifrarPeticion(PaqueteProxy paquete, PrintWriter escritor) {
        try {
            SobreHibrido sobre = GSON.fromJson(paquete.getSobreJson(), SobreHibrido.class);
            if (sobre == null || sobre.getLlaveAesCifrada() == null || sobre.getIv() == null || sobre.getDatosCifrados() == null) {
                escritor.println(GSON.toJson(new RespuestaServidor(false, HTTP_BAD_REQUEST, "Sobre cifrado malformado", null)));
                return null;
            }
            String peticionJson = CifradoHibridoUtil.descifrarHibrido(
                    sobre.getLlaveAesCifrada(), sobre.getIv(), sobre.getDatosCifrados(), llavePrivadaServidor);
            PeticionCliente peticion = GSON.fromJson(peticionJson, PeticionCliente.class);
            if (peticion == null) {
                escritor.println(GSON.toJson(new RespuestaServidor(false, HTTP_BAD_REQUEST, "Petición vacía", null)));
                return null;
            }
            return peticion;
        } catch (GeneralSecurityException | JsonParseException | IllegalArgumentException ex) {
            escritor.println(GSON.toJson(new RespuestaServidor(false, HTTP_BAD_REQUEST, "No se pudo descifrar o interpretar la petición", null)));
            return null;
        }
    }

    private RespuestaServidor evaluarYProcesar(PeticionCliente peticion) {
        if (!antiReplayCache.validarYRegistrar(peticion.getTimestamp(), "cli:" + peticion.getNonce())) {
            System.out.println("[SERVIDOR] ALERTA: Petición de cliente expirada o repetida (Anti-Replay).");
            return new RespuestaServidor(false, HTTP_FORBIDDEN, "Petición expirada o repetida (Anti-Replay)", null);
        }
        return despachador.procesar(peticion);
    }

    private void enviarRespuesta(RespuestaServidor respuesta, String claveRespuestaAes, PrintWriter escritor)
            throws GeneralSecurityException {
        String respuestaJson = GSON.toJson(respuesta);
        if (claveRespuestaAes != null && !claveRespuestaAes.isEmpty()) {
            SobreHibrido sobreRespuesta = cifrarRespuestaAes(respuestaJson, claveRespuestaAes);
            escritor.println(GSON.toJson(sobreRespuesta));
        } else {
            escritor.println(respuestaJson);
        }
    }

    private String leerLineaConLimite(InputStream flujoEntrada, int maxBytes) throws IOException {
        BufferedInputStream entradaBuffer = new BufferedInputStream(flujoEntrada, TAMANO_BUFFER_LECTURA);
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
                throw new IllegalStateException("Trama excedida");
            }
            bufferSalida.write(byteLeido);
        }
        return new String(bufferSalida.toByteArray(), StandardCharsets.UTF_8);
    }

    private SobreHibrido cifrarRespuestaAes(String jsonPlano, String aesB64) throws GeneralSecurityException {
        byte[] aesBytes = Base64.getDecoder().decode(aesB64);
        byte[] iv = new byte[TAMANO_IV_AES];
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
}
