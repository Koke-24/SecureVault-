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

    public UsuarioRecord buscarPorUsuario(Connection conn, String username) throws SQLException {
        String sql = "SELECT u.id_usuario, u.usuario, u.hash_password, u.salt, u.secreto_mfa, "
                + "u.llave_publica, r.nombre AS rol, u.activo, u.intentos_fallidos "
                + "FROM usuarios u INNER JOIN roles r ON u.id_rol = r.id_rol "
                + "WHERE u.usuario = ? LIMIT 1";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, username);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return null;
                }
                UsuarioRecord u = new UsuarioRecord();
                u.idUsuario = rs.getInt("id_usuario");
                u.usuario = rs.getString("usuario");
                u.hashPassword = rs.getString("hash_password");
                u.salt = rs.getString("salt");
                u.secretoMfa = rs.getString("secreto_mfa");
                u.llavePublica = rs.getString("llave_publica");
                u.rol = rs.getString("rol");
                u.activo = rs.getBoolean("activo");
                u.intentosFallidos = rs.getInt("intentos_fallidos");
                return u;
            }
        }
    }

    public UsuarioRecord buscarPorId(Connection conn, int idUsuario) throws SQLException {
        String sql = "SELECT u.id_usuario, u.usuario, u.hash_password, u.salt, u.secreto_mfa, "
                + "u.llave_publica, r.nombre AS rol, u.activo, u.intentos_fallidos "
                + "FROM usuarios u INNER JOIN roles r ON u.id_rol = r.id_rol "
                + "WHERE u.id_usuario = ? LIMIT 1";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, idUsuario);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return null;
                }
                UsuarioRecord u = new UsuarioRecord();
                u.idUsuario = rs.getInt("id_usuario");
                u.usuario = rs.getString("usuario");
                u.hashPassword = rs.getString("hash_password");
                u.salt = rs.getString("salt");
                u.secretoMfa = rs.getString("secreto_mfa");
                u.llavePublica = rs.getString("llave_publica");
                u.rol = rs.getString("rol");
                u.activo = rs.getBoolean("activo");
                u.intentosFallidos = rs.getInt("intentos_fallidos");
                return u;
            }
        }
    }

    public void incrementarIntentosFallidos(Connection conn, int idUsuario) throws SQLException {
        String sql = "UPDATE usuarios SET intentos_fallidos = intentos_fallidos + 1 WHERE id_usuario = ?";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, idUsuario);
            ps.executeUpdate();
        }
    }

    public void resetearIntentosFallidos(Connection conn, int idUsuario) throws SQLException {
        String sql = "UPDATE usuarios SET intentos_fallidos = 0 WHERE id_usuario = ?";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, idUsuario);
            ps.executeUpdate();
        }
    }
}
