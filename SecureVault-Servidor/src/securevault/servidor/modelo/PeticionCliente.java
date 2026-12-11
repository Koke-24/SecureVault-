package securevault.servidor.modelo;

public class PeticionCliente {

    private String accion;
    private String token;
    private String payloadJson;
    private String claveRespuestaAes;
    private long timestamp;
    private String nonce;

    public PeticionCliente() {}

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

    public long getTimestamp() {
        return timestamp;
    }

    public String getNonce() {
        return nonce;
    }
}
