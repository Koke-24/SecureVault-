package securevault.servidor.dao;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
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

    public synchronized void registrar(Connection conn, Integer idUsuario, String accion, String detalle) throws Exception {
        String hashAnterior = HASH_GENESIS;
        String sqlUltimo = "SELECT hash_registro FROM bitacora_seguridad ORDER BY id_registro DESC LIMIT 1";
        try (PreparedStatement ps = conn.prepareStatement(sqlUltimo);
             ResultSet rs = ps.executeQuery()) {
            if (rs.next()) {
                hashAnterior = rs.getString("hash_registro");
            }
        }

        // Se fija la fecha exacta como String para que MySQL DATETIME la almacene sin desfase de zona horaria
        long ahoraMs = (System.currentTimeMillis() / 1000L) * 1000L;
        String fechaStr = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss").format(new Date(ahoraMs));
        String detalleSeguro = detalle != null && detalle.length() > 500 ? detalle.substring(0, 500) : String.valueOf(detalle);

        String cadena = construirCadenaHash(hashAnterior, fechaStr, idUsuario, accion, detalleSeguro);
        String hashRegistro = FirmaDigitalUtil.sha256Hex(cadena);

        String sqlInsert = "INSERT INTO bitacora_seguridad (fecha, id_usuario, accion, detalle, hash_anterior, hash_registro) "
                + "VALUES (?, ?, ?, ?, ?, ?)";
        try (PreparedStatement ps = conn.prepareStatement(sqlInsert)) {
            ps.setString(1, fechaStr);
            if (idUsuario != null) {
                ps.setInt(2, idUsuario);
            } else {
                ps.setNull(2, java.sql.Types.INTEGER);
            }
            ps.setString(3, accion);
            ps.setString(4, detalleSeguro);
            ps.setString(5, hashAnterior);
            ps.setString(6, hashRegistro);
            ps.executeUpdate();
        }
    }

    public List<RegistroBitacoraDTO> listarTodos(Connection conn) throws Exception {
        List<RegistroBitacoraDTO> lista = new ArrayList<>();
        String sql = "SELECT id_registro, DATE_FORMAT(fecha, '%Y-%m-%d %H:%i:%s') AS fecha_str, "
                + "id_usuario, accion, detalle, hash_anterior, hash_registro "
                + "FROM bitacora_seguridad ORDER BY id_registro ASC";
        try (PreparedStatement ps = conn.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                RegistroBitacoraDTO dto = new RegistroBitacoraDTO();
                dto.idRegistro = rs.getLong("id_registro");
                dto.fecha = rs.getString("fecha_str");
                int uid = rs.getInt("id_usuario");
                dto.idUsuario = rs.wasNull() ? null : uid;
                dto.accion = rs.getString("accion");
                dto.detalle = rs.getString("detalle");
                dto.hashAnterior = rs.getString("hash_anterior");
                dto.hashRegistro = rs.getString("hash_registro");
                lista.add(dto);
            }
        }
        return lista;
    }

    public static String construirCadenaHash(String hashAnterior, String fechaStr, Integer idUsuario, String accion, String detalle) {
        return hashAnterior + "|" + fechaStr + "|" + (idUsuario == null ? "0" : idUsuario) + "|" + accion + "|" + detalle;
    }
}
