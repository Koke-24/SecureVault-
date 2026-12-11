package securevault.proxy;

import com.google.gson.Gson;
import java.io.BufferedInputStream;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Properties;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import securevault.proxy.modelo.PaqueteProxy;
import securevault.proxy.modelo.RespuestaServidor;
import securevault.proxy.seguridad.ControladorTasa;
import securevault.proxy.seguridad.HmacUtil;

/**
 * Proxy / Firewall de Aplicación (Reverse Proxy) en proyecto independiente (SecureVault-Proxy).
 * Oculta la IP/puerto del Servidor Central y MySQL, aplica Rate Limiting y tamaño máximo de trama,
 * y autentica cada mensaje reenviado mediante Access Key ID + HmacSHA256 (PSK desde variable de entorno).
 */
public class ProxyMain {

    private static final String ARCHIVO_CONFIG = "proxy.properties";
    private static final int TIMEOUT_SOCKET_MS = 10000;
    private static final int TAMANO_POOL_HILOS = 24;
    private static final int HTTP_BAD_REQUEST = 400;
    private static final int HTTP_PAYLOAD_TOO_LARGE = 413;
    private static final int HTTP_TOO_MANY_REQUESTS = 429;
    private static final Gson GSON = new Gson();

    private final int puertoProxy;
    private final String servidorHost;
    private final int servidorPuerto;
    private final String accessKeyId;
    private final String psk;
    private final int rateLimitPorSegundo;
    private final int maxBufferBytes;
    private final ControladorTasa controladorTasa;

    public ProxyMain() throws IOException {
        Properties props = new Properties();
        File archivoExterno = new File(ARCHIVO_CONFIG);
        if (archivoExterno.exists()) {
            try (FileInputStream entrada = new FileInputStream(archivoExterno)) {
                props.load(entrada);
            }
        } else {
            try (InputStream recurso = ProxyMain.class.getResourceAsStream(ARCHIVO_CONFIG)) {
                if (recurso == null) {
                    throw new IOException("No se encontró " + ARCHIVO_CONFIG);
                }
                props.load(recurso);
            }
        }
        this.puertoProxy = Integer.parseInt(props.getProperty("proxy.puerto", "5005").trim());
        this.servidorHost = props.getProperty("servidor.host", "127.0.0.1").trim();
        this.servidorPuerto = Integer.parseInt(props.getProperty("servidor.puerto", "5006").trim());
        this.accessKeyId = props.getProperty("proxy.accessKeyId", "PROXY-SV-01").trim();

        String envPsk = System.getenv("SECUREVAULT_PROXY_PSK");
        this.psk = (envPsk != null && !envPsk.trim().isEmpty())
                ? envPsk.trim()
                : props.getProperty("proxy.psk", "").trim();

        if (this.psk.isEmpty() || this.psk.contains("<") || this.psk.contains(">") || this.psk.length() < 16) {
            throw new IllegalStateException("Configuración inválida para proxy.psk / SECUREVAULT_PROXY_PSK.");
        }

        this.rateLimitPorSegundo = Integer.parseInt(props.getProperty("proxy.rateLimitPorSegundo", "20").trim());
        this.maxBufferBytes = Integer.parseInt(props.getProperty("proxy.maxBufferBytes", "10485760").trim());
        this.controladorTasa = new ControladorTasa(this.rateLimitPorSegundo);
    }

    public static void main(String[] args) {
        try {
            new ProxyMain().iniciar();
        } catch (IOException | IllegalStateException | NumberFormatException ex) {
            System.err.println("[PROXY] Error fatal al iniciar: " + ex.getMessage());
        }
    }

    public void iniciar() throws IOException {
        ExecutorService pool = Executors.newFixedThreadPool(TAMANO_POOL_HILOS);
        System.out.println("====================================================");
        System.out.println("  SecureVault-Proxy | Proxy / Firewall");
        System.out.println("====================================================");
        System.out.println("[PROXY] Escuchando en puerto " + puertoProxy
                + " -> Backend " + servidorHost + ":" + servidorPuerto);
        System.out.println("[PROXY] Rate Limit: " + rateLimitPorSegundo + " req/s | Max Buffer: " + maxBufferBytes + " bytes");

        try (ServerSocket serverSocket = new ServerSocket(puertoProxy)) {
            while (true) {
                Socket socketCliente = serverSocket.accept();
                pool.submit(() -> manejarCliente(socketCliente));
            }
        } finally {
            pool.shutdown();
        }
    }

    private void manejarCliente(Socket socketCliente) {
        String ipCliente = socketCliente.getInetAddress().getHostAddress();
        try (Socket cliente = configurarTimeout(socketCliente);
             PrintWriter escritorCliente = new PrintWriter(
                     new OutputStreamWriter(cliente.getOutputStream(), StandardCharsets.UTF_8), true)) {

            if (!controladorTasa.permitir(ipCliente)) {
                System.out.println("[PROXY] 429 RATE LIMIT excedido para IP: " + ipCliente);
                escritorCliente.println(GSON.toJson(
                        new RespuestaServidor(false, HTTP_TOO_MANY_REQUESTS, "Demasiadas peticiones (Rate Limit)", null)));
                return;
            }

            String sobreJson = leerSobreCliente(cliente, escritorCliente, ipCliente);
            if (sobreJson == null) {
                return;
            }

            PaqueteProxy paquete = new PaqueteProxy(accessKeyId, sobreJson);
            paquete.setHmac(HmacUtil.generarHmacHex(paquete.obtenerCadenaFirma(), psk));

            String respuesta = reenviarAlServidor(paquete);
            if (respuesta != null) {
                escritorCliente.println(respuesta);
            }
        } catch (IOException | GeneralSecurityException ex) {
            System.err.println("[PROXY] Error reenviando petición de " + ipCliente + ": " + ex.getMessage());
        }
    }

    private String leerSobreCliente(Socket cliente, PrintWriter escritorCliente, String ipCliente) throws IOException {
        try {
            String sobreJson = leerLineaConLimite(cliente.getInputStream(), maxBufferBytes);
            if (sobreJson == null || sobreJson.trim().isEmpty()) {
                escritorCliente.println(GSON.toJson(new RespuestaServidor(false, HTTP_BAD_REQUEST, "Trama vacía", null)));
                return null;
            }
            return sobreJson;
        } catch (BufferExcedidoException ex) {
            System.out.println("[PROXY] 413 BUFFER EXCEDIDO desde IP: " + ipCliente);
            escritorCliente.println(GSON.toJson(
                    new RespuestaServidor(false, HTTP_PAYLOAD_TOO_LARGE, "Tamaño máximo de trama excedido", null)));
            return null;
        }
    }

    private String reenviarAlServidor(PaqueteProxy paquete) throws IOException {
        try (Socket socketBackend = conectarBackend();
             PrintWriter escritorBackend = new PrintWriter(
                     new OutputStreamWriter(socketBackend.getOutputStream(), StandardCharsets.UTF_8), true);
             BufferedReader lectorBackend = new BufferedReader(
                     new InputStreamReader(socketBackend.getInputStream(), StandardCharsets.UTF_8))) {

            escritorBackend.println(GSON.toJson(paquete));
            return lectorBackend.readLine();
        }
    }

    private Socket configurarTimeout(Socket socket) throws IOException {
        socket.setSoTimeout(TIMEOUT_SOCKET_MS);
        return socket;
    }

    private Socket conectarBackend() throws IOException {
        Socket socketBackend = new Socket(servidorHost, servidorPuerto);
        socketBackend.setSoTimeout(TIMEOUT_SOCKET_MS);
        return socketBackend;
    }

    private String leerLineaConLimite(InputStream flujoEntrada, int maxBytes) throws IOException, BufferExcedidoException {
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
                throw new BufferExcedidoException();
            }
            bufferSalida.write(byteLeido);
        }
        return new String(bufferSalida.toByteArray(), StandardCharsets.UTF_8);
    }

    private static final class BufferExcedidoException extends Exception {
    }
}
