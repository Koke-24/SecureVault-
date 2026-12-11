package securevault.cliente.modelo;

public class RegistroBitacoraDTO {

    private long idRegistro;
    private String fecha;
    private Integer idUsuario;
    private String accion;
    private String detalle;
    private String hashAnterior;
    private String hashRegistro;
    private String estadoValidacion = "PENDIENTE";

    public long getIdRegistro() {
        return idRegistro;
    }

    public String getFecha() {
        return fecha;
    }

    public Integer getIdUsuario() {
        return idUsuario;
    }

    public String getAccion() {
        return accion;
    }

    public String getDetalle() {
        return detalle;
    }

    public String getHashAnterior() {
        return hashAnterior;
    }

    public String getHashRegistro() {
        return hashRegistro;
    }

    public String getEstadoValidacion() {
        return estadoValidacion;
    }

    public void setEstadoValidacion(String estadoValidacion) {
        this.estadoValidacion = estadoValidacion;
    }
}
