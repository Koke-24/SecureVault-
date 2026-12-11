package securevault.cliente.modelo;

public class RespuestaServidor {

    private boolean exito;
    private int codigo;
    private String mensaje;
    private String payloadJson;

    public RespuestaServidor() {}

    public RespuestaServidor(boolean exito, int codigo, String mensaje, String payloadJson) {
        this.exito = exito;
        this.codigo = codigo;
        this.mensaje = mensaje;
        this.payloadJson = payloadJson;
    }

    public boolean isExito() {
        return exito;
    }

    public void setExito(boolean exito) {
        this.exito = exito;
    }

    public int getCodigo() {
        return codigo;
    }

    public void setCodigo(int codigo) {
        this.codigo = codigo;
    }

    public String getMensaje() {
        return mensaje;
    }

    public void setMensaje(String mensaje) {
        this.mensaje = mensaje;
    }

    public String getPayloadJson() {
        return payloadJson;
    }

    public void setPayloadJson(String payloadJson) {
        this.payloadJson = payloadJson;
    }
}
