package securevault.cliente.modelo;

import java.util.UUID;

public class PeticionCliente {
    public String accion;
    public String token;
    public String payloadJson;
    public String claveRespuestaAes;
    public long timestamp;
    public String nonce;

    public PeticionCliente() {}

    public PeticionCliente(String accion, String token, String payloadJson) {
        this.accion = accion;
        this.token = token;
        this.payloadJson = payloadJson;
        this.timestamp = System.currentTimeMillis();
        this.nonce = UUID.randomUUID().toString();
    }
}
