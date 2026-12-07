package securevault.servidor.modelo;

public class RespuestaServidor {
    public boolean exito;
    public int codigo;
    public String mensaje;
    public String payloadJson;

    public RespuestaServidor() {}

    public RespuestaServidor(boolean exito, int codigo, String mensaje, String payloadJson) {
        this.exito = exito;
        this.codigo = codigo;
        this.mensaje = mensaje;
        this.payloadJson = payloadJson;
    }
}
