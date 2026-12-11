package securevault.servidor.dao;

import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import securevault.servidor.modelo.RegistroBitacoraDTO;
import securevault.servidor.seguridad.FirmaDigitalUtil;

/**
 * DAO para bitacora_seguridad con encadenamiento criptográfico SHA-256 (sin UPDATE ni DELETE).
 */
public class BitacoraDAO {

    private static final String HASH_GENESIS =
            "0000000000000000000000000000000000000000000000000000000000000000";

    public synchronized void registrar(Connection conexion, Integer idUsuario, String accion, String detalle)
            throws SQLException, GeneralSecurityException {
        if (!conexion.getAutoCommit()) {
            throw new IllegalStateException("La bitácora debe registrarse con autoCommit activo para preservar el encadenamiento.");
        }

        String hashAnterior = HASH_GENESIS;
        String sqlUltimo = "SELECT hash_registro FROM bitacora_seguridad ORDER BY id_registro DESC LIMIT 1";
        try (PreparedStatement statement = conexion.prepareStatement(sqlUltimo);
             ResultSet resultados = statement.executeQuery()) {
            if (resultados.next()) {
                hashAnterior = resultados.getString("hash_registro");
            }
        }

        long ahoraMs = (System.currentTimeMillis() / 1000L) * 1000L;
        String fechaTexto = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss").format(new Date(ahoraMs));
        String detalleSeguro = detalle != null && detalle.length() > 500 ? detalle.substring(0, 500) : String.valueOf(detalle);

        String cadena = construirCadenaHash(hashAnterior, fechaTexto, idUsuario, accion, detalleSeguro);
        String hashRegistro = FirmaDigitalUtil.sha256Hex(cadena);

        String sqlInsert = "INSERT INTO bitacora_seguridad (fecha, id_usuario, accion, detalle, hash_anterior, hash_registro) "
                + "VALUES (?, ?, ?, ?, ?, ?)";
        try (PreparedStatement statement = conexion.prepareStatement(sqlInsert)) {
            statement.setString(1, fechaTexto);
            if (idUsuario != null) {
                statement.setInt(2, idUsuario);
            } else {
                statement.setNull(2, java.sql.Types.INTEGER);
            }
            statement.setString(3, accion);
            statement.setString(4, detalleSeguro);
            statement.setString(5, hashAnterior);
            statement.setString(6, hashRegistro);
            statement.executeUpdate();
        }
    }

    public List<RegistroBitacoraDTO> listarTodos(Connection conexion) throws SQLException {
        List<RegistroBitacoraDTO> lista = new ArrayList<>();
        String sql = "SELECT id_registro, DATE_FORMAT(fecha, '%Y-%m-%d %H:%i:%s') AS fecha_str, "
                + "id_usuario, accion, detalle, hash_anterior, hash_registro "
                + "FROM bitacora_seguridad ORDER BY id_registro ASC";
        try (PreparedStatement statement = conexion.prepareStatement(sql);
             ResultSet resultados = statement.executeQuery()) {
            while (resultados.next()) {
                RegistroBitacoraDTO registro = new RegistroBitacoraDTO();
                registro.setIdRegistro(resultados.getLong("id_registro"));
                registro.setFecha(resultados.getString("fecha_str"));
                int uid = resultados.getInt("id_usuario");
                registro.setIdUsuario(resultados.wasNull() ? null : uid);
                registro.setAccion(resultados.getString("accion"));
                registro.setDetalle(resultados.getString("detalle"));
                registro.setHashAnterior(resultados.getString("hash_anterior"));
                registro.setHashRegistro(resultados.getString("hash_registro"));
                lista.add(registro);
            }
        }
        return lista;
    }

    public static String construirCadenaHash(String hashAnterior, String fechaStr, Integer idUsuario, String accion, String detalle) {
        return hashAnterior + "|" + fechaStr + "|" + (idUsuario == null ? "0" : idUsuario) + "|" + accion + "|" + detalle;
    }
}
