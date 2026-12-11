package securevault.cliente.modelo;

import java.util.UUID;

public class PeticionCliente {

    private String accion;
    private String token;
    private String payloadJson;
    private String claveRespuestaAes;
    private long timestamp;
    private String nonce;

    public PeticionCliente() {}

    public PeticionCliente(String accion, String token, String payloadJson) {
        this.accion = accion;
        this.token = token;
        this.payloadJson = payloadJson;
        this.timestamp = System.currentTimeMillis();
        this.nonce = UUID.randomUUID().toString();
    }

    public String getAccion() {
        return accion;
    }

    public String getToken() {
        return token;
    }

    public String getPayloadJson() {
        return payloadJson;
    }

    public String getClaveRespuestaAes() {
        return claveRespuestaAes;
    }

    public void setClaveRespuestaAes(String claveRespuestaAes) {
        this.claveRespuestaAes = claveRespuestaAes;
    }

    public long getTimestamp() {
        return timestamp;
    }

    public String getNonce() {
        return nonce;
    }
}
