package securevault.servidor.dao;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

/**
 * DAO para consulta y control de intentos de usuarios mediante PreparedStatement.
 */
public class UsuarioDAO {

    public static final class UsuarioRecord {
        public int idUsuario;
        public String usuario;
        public String hashPassword;
        public String salt;
        public String secretoMfa;
        public String llavePublica;
        public String rol;
        public boolean activo;
        public int intentosFallidos;
    }

    public UsuarioRecord buscarPorUsuario(Connection conexion, String username) throws SQLException {
        String sql = "SELECT u.id_usuario, u.usuario, u.hash_password, u.salt, u.secreto_mfa, "
                + "u.llave_publica, r.nombre AS rol, u.activo, u.intentos_fallidos "
                + "FROM usuarios u INNER JOIN roles r ON u.id_rol = r.id_rol "
                + "WHERE u.usuario = ? LIMIT 1";
        try (PreparedStatement statement = conexion.prepareStatement(sql)) {
            statement.setString(1, username);
            try (ResultSet resultados = statement.executeQuery()) {
                return resultados.next() ? mapearUsuario(resultados) : null;
            }
        }
    }

    public UsuarioRecord buscarPorId(Connection conexion, int idUsuario) throws SQLException {
        String sql = "SELECT u.id_usuario, u.usuario, u.hash_password, u.salt, u.secreto_mfa, "
                + "u.llave_publica, r.nombre AS rol, u.activo, u.intentos_fallidos "
                + "FROM usuarios u INNER JOIN roles r ON u.id_rol = r.id_rol "
                + "WHERE u.id_usuario = ? LIMIT 1";
        try (PreparedStatement statement = conexion.prepareStatement(sql)) {
            statement.setInt(1, idUsuario);
            try (ResultSet resultados = statement.executeQuery()) {
                return resultados.next() ? mapearUsuario(resultados) : null;
            }
        }
    }

    public void incrementarIntentosFallidos(Connection conexion, int idUsuario) throws SQLException {
        String sql = "UPDATE usuarios SET intentos_fallidos = intentos_fallidos + 1 WHERE id_usuario = ?";
        try (PreparedStatement statement = conexion.prepareStatement(sql)) {
            statement.setInt(1, idUsuario);
            statement.executeUpdate();
        }
    }

    public void resetearIntentosFallidos(Connection conexion, int idUsuario) throws SQLException {
        String sql = "UPDATE usuarios SET intentos_fallidos = 0 WHERE id_usuario = ?";
        try (PreparedStatement statement = conexion.prepareStatement(sql)) {
            statement.setInt(1, idUsuario);
            statement.executeUpdate();
        }
    }

    private UsuarioRecord mapearUsuario(ResultSet resultados) throws SQLException {
        UsuarioRecord usuario = new UsuarioRecord();
        usuario.idUsuario = resultados.getInt("id_usuario");
        usuario.usuario = resultados.getString("usuario");
        usuario.hashPassword = resultados.getString("hash_password");
        usuario.salt = resultados.getString("salt");
        usuario.secretoMfa = resultados.getString("secreto_mfa");
        usuario.llavePublica = resultados.getString("llave_publica");
        usuario.rol = resultados.getString("rol");
        usuario.activo = resultados.getBoolean("activo");
        usuario.intentosFallidos = resultados.getInt("intentos_fallidos");
        return usuario;
    }
}
