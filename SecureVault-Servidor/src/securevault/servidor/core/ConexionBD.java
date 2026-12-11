package securevault.servidor.core;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;

public class ConexionBD {

    private final String url;
    private final String usuario;
    private final String clave;

    public ConexionBD(ConfigServidor config) {
        this.url = config.getDbUrl();
        this.usuario = config.getDbUsuario();
        this.clave = config.getDbClave();
    }

    public Connection obtenerConexion() throws SQLException {
        return DriverManager.getConnection(url, usuario, clave);
    }
}
