package securevault.proxy.modelo;

import java.util.UUID;

public class PaqueteProxy {
    public String accessKeyId;
    public String sobreJson;
    public long timestamp;
    public String nonce;
    public String hmac;

    public PaqueteProxy() {}

    public PaqueteProxy(String accessKeyId, String sobreJson) {
        this.accessKeyId = accessKeyId;
        this.sobreJson = sobreJson;
        this.timestamp = System.currentTimeMillis();
        this.nonce = UUID.randomUUID().toString();
    }

    public String obtenerCadenaFirma() {
        return timestamp + "|" + nonce + "|" + sobreJson;
    }
}
