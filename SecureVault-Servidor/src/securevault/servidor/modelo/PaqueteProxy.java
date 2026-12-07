package securevault.servidor.modelo;

public class PaqueteProxy {
    public String accessKeyId;
    public String sobreJson;
    public String hmac;

    public PaqueteProxy() {}

    public PaqueteProxy(String accessKeyId, String sobreJson, String hmac) {
        this.accessKeyId = accessKeyId;
        this.sobreJson = sobreJson;
        this.hmac = hmac;
    }
}
