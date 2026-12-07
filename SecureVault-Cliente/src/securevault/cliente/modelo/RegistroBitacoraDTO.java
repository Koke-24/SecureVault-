package securevault.cliente.modelo;

public class RegistroBitacoraDTO {
    public long idRegistro;
    public String fecha;
    public Integer idUsuario;
    public String accion;
    public String detalle;
    public String hashAnterior;
    public String hashRegistro;
    public String estadoValidacion = "PENDIENTE";
}
