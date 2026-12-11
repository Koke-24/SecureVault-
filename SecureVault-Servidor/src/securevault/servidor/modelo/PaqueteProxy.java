package securevault.servidor.modelo;

public class PaqueteProxy {

    private String accessKeyId;
    private String sobreJson;
    private String hmac;
    private long timestamp;
    private String nonce;

    public PaqueteProxy() {}

    public String getAccessKeyId() {
        return accessKeyId;
    }

    public String getSobreJson() {
        return sobreJson;
    }

    public String getHmac() {
        return hmac;
    }

    public long getTimestamp() {
        return timestamp;
    }

    public String getNonce() {
        return nonce;
    }

    public String obtenerCadenaFirma() {
        return accessKeyId + "|" + timestamp + "|" + nonce + "|" + sobreJson;
    }
}
