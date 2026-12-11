package securevault.proxy;

import com.google.gson.Gson;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import securevault.proxy.modelo.PaqueteProxy;
import securevault.proxy.modelo.RespuestaServidor;
import securevault.proxy.seguridad.HmacUtil;

/**
 * Proxy / Firewall de Aplicación (Reverse Proxy) en proyecto independiente (SecureVault-Consola).
 * Oculta la IP/puerto del Servidor Central y MySQL, aplica Rate Limiting y tamaño máximo de trama,
 * y autentica cada mensaje reenviado mediante Access Key ID + HmacSHA256 (PSK desde variable de entorno).
 */
public class ProxyMain {

    private static final String ARCHIVO_CONFIG = "proxy.properties";
    private static final Gson GSON = new Gson();

    private final int puertoProxy;
    private final String servidorHost;
    private final int servidorPuerto;
    private final String accessKeyId;
    private final String psk;
    private final int rateLimitPorSegundo;
    private final int maxBufferBytes;

    private final Map<String, VentanaTasa> controlTasas = new ConcurrentHashMap<>();

    private static final class VentanaTasa {
        long segundoActual;
        final AtomicInteger contador = new AtomicInteger(0);
    }

    public ProxyMain() throws IOException {
        Properties props = new Properties();
        File externo = new File(ARCHIVO_CONFIG);
        if (externo.exists()) {
            try (FileInputStream in = new FileInputStream(externo)) {
                props.load(in);
            }
        } else {
            try (InputStream in = ProxyMain.class.getResourceAsStream(ARCHIVO_CONFIG)) {
                if (in == null) {
                    throw new IOException("No se encontró " + ARCHIVO_CONFIG);
                }
                props.load(in);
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

        this.rateLimitPorSegundo = Integer.parseInt(props.getProperty("proxy.rateLimitPorSegundo", "20").trim());
        this.maxBufferBytes = Integer.parseInt(props.getProperty("proxy.maxBufferBytes", "10485760").trim());
    }

    public static void main(String[] args) {
        try {
            new ProxyMain().iniciar();
        } catch (Exception e) {
            System.err.println("[PROXY] Error fatal al iniciar: " + e.getMessage());
            e.printStackTrace();
        }
    }

    public void iniciar() throws IOException {
        ExecutorService pool = Executors.newFixedThreadPool(24);
        System.out.println("====================================================");
        System.out.println("  SecureVault-Proxy | Proxy / Firewall");
        System.out.println("====================================================");
        System.out.println("[PROXY] Escuchando en puerto " + puertoProxy
                + " -> Backend " + servidorHost + ":" + servidorPuerto);
        System.out.println("[PROXY] Rate Limit: " + rateLimitPorSegundo + " req/s | Max Buffer: " + maxBufferBytes + " bytes");

        try (ServerSocket serverSocket = new ServerSocket(puertoProxy)) {
            while (true) {
                Socket cliente = serverSocket.accept();
                pool.submit(() -> manejarCliente(cliente));
            }
        }
    }

    private void manejarCliente(Socket cliente) {
        String ip = cliente.getInetAddress().getHostAddress();
        try (Socket s = cliente;
             PrintWriter out = new PrintWriter(s.getOutputStream(), true)) {

            if (!permitirPorRateLimit(ip)) {
                System.out.println("[PROXY] 429 RATE LIMIT excedido para IP: " + ip);
                out.println(GSON.toJson(new RespuestaServidor(false, 429, "Demasiadas peticiones (Rate Limit)", null)));
                return;
            }

            String sobreJson = leerLineaConLimite(s.getInputStream(), maxBufferBytes);
            if (sobreJson == null || sobreJson.trim().isEmpty()) {
                out.println(GSON.toJson(new RespuestaServidor(false, 400, "Trama vacía", null)));
                return;
            }

            String hmac = HmacUtil.generarHmacHex(sobreJson, psk);
            PaqueteProxy paquete = new PaqueteProxy(accessKeyId, sobreJson, hmac);

            try (Socket backend = new Socket(servidorHost, servidorPuerto);
                 PrintWriter outBack = new PrintWriter(backend.getOutputStream(), true);
                 BufferedReader inBack = new BufferedReader(new InputStreamReader(backend.getInputStream(), StandardCharsets.UTF_8))) {

                outBack.println(GSON.toJson(paquete));
                String respuesta = inBack.readLine();
                if (respuesta != null) {
                    out.println(respuesta);
                }
            }
        } catch (BufferExcedidoException e) {
            System.out.println("[PROXY] 413 BUFFER EXCEDIDO desde IP: " + ip);
        } catch (Exception e) {
            System.err.println("[PROXY] Error reenviando petición de " + ip + ": " + e.getMessage());
        }
    }

    private boolean permitirPorRateLimit(String ip) {
        long segundo = System.currentTimeMillis() / 1000L;
        VentanaTasa v = controlTasas.computeIfAbsent(ip, k -> new VentanaTasa());
        synchronized (v) {
            if (v.segundoActual != segundo) {
                v.segundoActual = segundo;
                v.contador.set(0);
            }
            return v.contador.incrementAndGet() <= rateLimitPorSegundo;
        }
    }

    private String leerLineaConLimite(InputStream is, int maxBytes) throws IOException, BufferExcedidoException {
        byte[] buf = new byte[Math.min(maxBytes, 8192)];
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        int total = 0;
        int b;
        while ((b = is.read()) != -1) {
            if (b == '\n') {
                break;
            }
            if (b == '\r') {
                continue;
            }
            total++;
            if (total > maxBytes) {
                throw new BufferExcedidoException();
            }
            baos.write(b);
        }
        return new String(baos.toByteArray(), StandardCharsets.UTF_8);
    }

    private static final class BufferExcedidoException extends Exception {
    }
}
