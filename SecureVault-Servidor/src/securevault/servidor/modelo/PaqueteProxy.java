package securevault.servidor.modelo;

public class PaqueteProxy {
    public String accessKeyId;
    public String sobreJson;
    public long timestamp;
    public String nonce;
    public String hmac;

    public PaqueteProxy() {}

    public PaqueteProxy(String accessKeyId, String sobreJson, long timestamp, String nonce, String hmac) {
        this.accessKeyId = accessKeyId;
        this.sobreJson = sobreJson;
        this.timestamp = timestamp;
        this.nonce = nonce;
        this.hmac = hmac;
    }

    public String obtenerCadenaFirma() {
        return timestamp + "|" + nonce + "|" + sobreJson;
    }
}
