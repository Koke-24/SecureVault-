package securevault.servidor.modelo;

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

    public int getCodigo() {
        return codigo;
    }

    public String getMensaje() {
        return mensaje;
    }

    public String getPayloadJson() {
        return payloadJson;
    }
}
