package securevault.cliente.red;

import com.google.gson.Gson;
import com.google.gson.JsonSyntaxException;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Base64;
import securevault.cliente.modelo.PeticionCliente;
import securevault.cliente.modelo.RespuestaServidor;
import securevault.cliente.modelo.SobreHibrido;
import securevault.cliente.seguridad.GestorLlaves;

/**
 * Cliente Socket TCP hacia el Proxy/Firewall con cifrado híbrido (RSA + AES/IV) en cada petición.
 */
public class ConexionProxy {

    private static final int TIMEOUT_SOCKET_MS = 10000;
    private static final Gson GSON = new Gson();
    private final GestorLlaves gestorLlaves;

    public ConexionProxy(GestorLlaves gestorLlaves) {
        this.gestorLlaves = gestorLlaves;
    }

    public RespuestaServidor enviarPeticion(String accion, String token, String payloadJson)
            throws IOException, GeneralSecurityException {
        byte[] claveRespuestaAes = gestorLlaves.generarClaveAesEfimera();
        try {
            PeticionCliente peticion = new PeticionCliente(accion, token, payloadJson);
            peticion.claveRespuestaAes = Base64.getEncoder().encodeToString(claveRespuestaAes);
            SobreHibrido sobreEnvio = gestorLlaves.cifrarHibridoParaServidor(GSON.toJson(peticion));

            String lineaRespuesta = intercambiarConProxy(GSON.toJson(sobreEnvio));
            if (lineaRespuesta == null || lineaRespuesta.trim().isEmpty()) {
                return crearError(502, "Sin respuesta del Proxy/Servidor.");
            }
            return interpretarRespuesta(lineaRespuesta, claveRespuestaAes);
        } finally {
            GestorLlaves.limpiar(claveRespuestaAes);
        }
    }

    private String intercambiarConProxy(String sobreJson) throws IOException {
        try (Socket socketProxy = conectarProxy();
             PrintWriter escritor = new PrintWriter(
                     new OutputStreamWriter(socketProxy.getOutputStream(), StandardCharsets.UTF_8), true);
             BufferedReader lector = new BufferedReader(
                     new InputStreamReader(socketProxy.getInputStream(), StandardCharsets.UTF_8))) {

            escritor.println(sobreJson);
            return lector.readLine();
        }
    }

    private Socket conectarProxy() throws IOException {
        Socket socketProxy = new Socket(gestorLlaves.getProxyHost(), gestorLlaves.getProxyPuerto());
        socketProxy.setSoTimeout(TIMEOUT_SOCKET_MS);
        return socketProxy;
    }

    private RespuestaServidor interpretarRespuesta(String lineaRespuesta, byte[] claveRespuestaAes)
            throws GeneralSecurityException {
        try {
            SobreHibrido sobreRespuesta = GSON.fromJson(lineaRespuesta, SobreHibrido.class);
            if (sobreRespuesta != null && sobreRespuesta.iv != null && sobreRespuesta.datosCifrados != null) {
                String respuestaJson = gestorLlaves.descifrarRespuestaAes(sobreRespuesta, claveRespuestaAes);
                RespuestaServidor respuesta = GSON.fromJson(respuestaJson, RespuestaServidor.class);
                return respuesta != null ? respuesta : crearError(502, "Respuesta descifrada inválida.");
            }

            RespuestaServidor errorPrevio = GSON.fromJson(lineaRespuesta, RespuestaServidor.class);
            if (errorPrevio != null && !errorPrevio.exito && errorPrevio.payloadJson == null) {
                return errorPrevio;
            }
            return crearError(502, "Respuesta rechazada: canal sin cifrado válido.");
        } catch (JsonSyntaxException ex) {
            return crearError(502, "Respuesta del servidor con formato JSON inválido.");
        }
    }

    private RespuestaServidor crearError(int codigo, String mensaje) {
        RespuestaServidor respuestaError = new RespuestaServidor();
        respuestaError.exito = false;
        respuestaError.codigo = codigo;
        respuestaError.mensaje = mensaje;
        return respuestaError;
    }
}
