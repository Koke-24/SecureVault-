package securevault.cliente.modelo;

public class SesionActual {

    private int idUsuario;
    private String usuario;
    private String rol;
    private String token;

    public int getIdUsuario() {
        return idUsuario;
    }

    public void setIdUsuario(int idUsuario) {
        this.idUsuario = idUsuario;
    }

    public String getUsuario() {
        return usuario;
    }

    public void setUsuario(String usuario) {
        this.usuario = usuario;
    }

    public String getRol() {
        return rol;
    }

    public void setRol(String rol) {
        this.rol = rol;
    }

    public String getToken() {
        return token;
    }

    public void setToken(String token) {
        this.token = token;
    }

    public void limpiar() {
        this.idUsuario = 0;
        this.usuario = null;
        this.rol = null;
        this.token = null;
    }
}
