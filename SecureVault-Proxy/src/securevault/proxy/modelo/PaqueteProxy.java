package securevault.proxy.modelo;

import java.util.UUID;

public class PaqueteProxy {

    private String accessKeyId;
    private String sobreJson;
    private String hmac;
    private long timestamp;
    private String nonce;

    public PaqueteProxy() {}

    public PaqueteProxy(String accessKeyId, String sobreJson) {
        this.accessKeyId = accessKeyId;
        this.sobreJson = sobreJson;
        this.timestamp = System.currentTimeMillis();
        this.nonce = UUID.randomUUID().toString();
    }

    public String getAccessKeyId() {
        return accessKeyId;
    }

    public String getSobreJson() {
        return sobreJson;
    }

    public String getHmac() {
        return hmac;
    }

    public void setHmac(String hmac) {
        this.hmac = hmac;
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
