package securevault.cliente.red;

import com.google.gson.Gson;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import securevault.cliente.modelo.PeticionCliente;
import securevault.cliente.modelo.RespuestaServidor;
import securevault.cliente.modelo.SobreHibrido;
import securevault.cliente.seguridad.GestorLlaves;

/**
 * Cliente Socket TCP hacia el Proxy/Firewall con cifrado híbrido (RSA + AES/IV) en cada petición.
 */
public class ConexionProxy {

    private static final Gson GSON = new Gson();
    private final GestorLlaves gestorLlaves;

    public ConexionProxy(GestorLlaves gestorLlaves) {
        this.gestorLlaves = gestorLlaves;
    }

    public RespuestaServidor enviarPeticion(String accion, String token, String payloadJson) throws Exception {
        byte[] claveRespAes = gestorLlaves.generarClaveAesEfimera();
        try {
            PeticionCliente peticion = new PeticionCliente(accion, token, payloadJson);
            peticion.claveRespuestaAes = Base64.getEncoder().encodeToString(claveRespAes);

            SobreHibrido sobreEnvio = gestorLlaves.cifrarHibridoParaServidor(GSON.toJson(peticion));

            try (Socket socket = new Socket(gestorLlaves.getProxyHost(), gestorLlaves.getProxyPuerto());
                 PrintWriter out = new PrintWriter(socket.getOutputStream(), true);
                 BufferedReader in = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8))) {

                out.println(GSON.toJson(sobreEnvio));
                String linea = in.readLine();
                if (linea == null || linea.trim().isEmpty()) {
                    RespuestaServidor err = new RespuestaServidor();
                    err.exito = false;
                    err.codigo = 502;
                    err.mensaje = "Sin respuesta del Proxy/Servidor.";
                    return err;
                }

                // Si el Proxy rechazó antes de llegar al Servidor (ej. 429 Rate Limit), devuelve RespuestaServidor directa
                if (linea.contains("\"exito\":")) {
                    return GSON.fromJson(linea, RespuestaServidor.class);
                }

                SobreHibrido sobreResp = GSON.fromJson(linea, SobreHibrido.class);
                String respJson = gestorLlaves.descifrarRespuestaAes(sobreResp, claveRespAes);
                return GSON.fromJson(respJson, RespuestaServidor.class);
            }
        } finally {
            GestorLlaves.limpiar(claveRespAes);
        }
    }
}
