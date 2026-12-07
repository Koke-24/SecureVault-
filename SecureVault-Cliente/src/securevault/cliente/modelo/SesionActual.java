package securevault.cliente.modelo;

public class SesionActual {
    public int idUsuario;
    public String usuario;
    public String rol;
    public String token;

    public void limpiar() {
        this.idUsuario = 0;
        this.usuario = null;
        this.rol = null;
        this.token = null;
    }
}
