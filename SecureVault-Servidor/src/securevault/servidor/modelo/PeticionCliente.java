package securevault.servidor.modelo;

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
    }
}
