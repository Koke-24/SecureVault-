package securevault.servidor.modelo;

public class RegistroBitacoraDTO {

    private long idRegistro;
    private String fecha;
    private Integer idUsuario;
    private String accion;
    private String detalle;
    private String hashAnterior;
    private String hashRegistro;

    public long getIdRegistro() {
        return idRegistro;
    }

    public void setIdRegistro(long idRegistro) {
        this.idRegistro = idRegistro;
    }

    public String getFecha() {
        return fecha;
    }

    public void setFecha(String fecha) {
        this.fecha = fecha;
    }

    public Integer getIdUsuario() {
        return idUsuario;
    }

    public void setIdUsuario(Integer idUsuario) {
        this.idUsuario = idUsuario;
    }

    public String getAccion() {
        return accion;
    }

    public void setAccion(String accion) {
        this.accion = accion;
    }

    public String getDetalle() {
        return detalle;
    }

    public void setDetalle(String detalle) {
        this.detalle = detalle;
    }

    public String getHashAnterior() {
        return hashAnterior;
    }

    public void setHashAnterior(String hashAnterior) {
        this.hashAnterior = hashAnterior;
    }

    public String getHashRegistro() {
        return hashRegistro;
    }

    public void setHashRegistro(String hashRegistro) {
        this.hashRegistro = hashRegistro;
    }
}
