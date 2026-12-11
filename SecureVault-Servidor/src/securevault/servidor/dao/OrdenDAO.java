package securevault.servidor.dao;

import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import securevault.servidor.dominio.ListaDocumentos;
import securevault.servidor.dominio.MontoPositivo;
import securevault.servidor.dominio.TextoSeguro;
import securevault.servidor.modelo.DocumentoDTO;
import securevault.servidor.modelo.OrdenDTO;
import securevault.servidor.seguridad.CifradoHibridoUtil;

/**
 * DAO de órdenes y documentos con cifrado AES en reposo y PreparedStatement.
 */
public class OrdenDAO {

    public int crearOrden(Connection conn, int idSolicitante, MontoPositivo monto,
            TextoSeguro beneficiario, TextoSeguro descripcion, String firmaSolicitante,
            ListaDocumentos docs, String aesKey) throws SQLException, GeneralSecurityException {

        String montoCif = CifradoHibridoUtil.cifrarConAes(monto.getValorFormateado(), aesKey);
        String benefCif = CifradoHibridoUtil.cifrarConAes(beneficiario.getValor(), aesKey);
        String descCif = CifradoHibridoUtil.cifrarConAes(descripcion.getValor(), aesKey);

        String sqlOrden = "INSERT INTO ordenes (id_solicitante, monto_cifrado, beneficiario_cifrado, "
                + "descripcion_cifrada, firma_solicitante, estado, fecha_creacion) "
                + "VALUES (?, ?, ?, ?, ?, 'PENDIENTE', NOW())";

        int idOrdenGenerado;
        try (PreparedStatement ps = conn.prepareStatement(sqlOrden, Statement.RETURN_GENERATED_KEYS)) {
            ps.setInt(1, idSolicitante);
            ps.setString(2, montoCif);
            ps.setString(3, benefCif);
            ps.setString(4, descCif);
            ps.setString(5, firmaSolicitante);
            ps.executeUpdate();
            try (ResultSet rs = ps.getGeneratedKeys()) {
                if (!rs.next()) {
                    throw new IllegalStateException("No se pudo obtener id_orden generado.");
                }
                idOrdenGenerado = rs.getInt(1);
            }
        }

        String sqlDoc = "INSERT INTO documentos_orden (id_orden, nombre_archivo, tipo_archivo, contenido) "
                + "VALUES (?, ?, ?, ?)";
        try (PreparedStatement psDoc = conn.prepareStatement(sqlDoc)) {
            for (DocumentoDTO doc : docs.getDocumentos()) {
                psDoc.setInt(1, idOrdenGenerado);
                psDoc.setString(2, doc.getNombreArchivo());
                psDoc.setString(3, doc.getTipoArchivo());
                psDoc.setBytes(4, Base64.getDecoder().decode(doc.getContenidoBase64()));
                psDoc.addBatch();
            }
            psDoc.executeBatch();
        }
        return idOrdenGenerado;
    }

    public List<OrdenDTO> listarOrdenes(Connection conn, String rol, int idUsuario, String aesKey)
            throws SQLException, GeneralSecurityException {
        StringBuilder sql = new StringBuilder(
                "SELECT o.id_orden, o.id_solicitante, us.usuario AS nombre_solicitante, "
                + "o.monto_cifrado, o.beneficiario_cifrado, o.descripcion_cifrada, o.firma_solicitante, "
                + "o.estado, o.id_autorizador, ua.usuario AS nombre_autorizador, o.firma_autorizador, "
                + "DATE_FORMAT(o.fecha_creacion, '%Y-%m-%d %H:%i:%s') AS fecha_creacion, "
                + "DATE_FORMAT(o.fecha_resolucion, '%Y-%m-%d %H:%i:%s') AS fecha_resolucion "
                + "FROM ordenes o "
                + "INNER JOIN usuarios us ON o.id_solicitante = us.id_usuario "
                + "LEFT JOIN usuarios ua ON o.id_autorizador = ua.id_usuario "
        );
        boolean filtrarPorSolicitante = "OPERADOR".equalsIgnoreCase(rol);
        if (filtrarPorSolicitante) {
            sql.append("WHERE o.id_solicitante = ? ");
        }
        sql.append("ORDER BY o.id_orden DESC");

        List<OrdenDTO> lista = new ArrayList<>();
        try (PreparedStatement ps = conn.prepareStatement(sql.toString())) {
            if (filtrarPorSolicitante) {
                ps.setInt(1, idUsuario);
            }
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    lista.add(mapearOrden(rs, aesKey));
                }
            }
        }
        return lista;
    }

    public OrdenDTO obtenerOrdenPorId(Connection conn, int idOrden, String aesKey)
            throws SQLException, GeneralSecurityException {
        String sql = "SELECT o.id_orden, o.id_solicitante, us.usuario AS nombre_solicitante, "
                + "o.monto_cifrado, o.beneficiario_cifrado, o.descripcion_cifrada, o.firma_solicitante, "
                + "o.estado, o.id_autorizador, ua.usuario AS nombre_autorizador, o.firma_autorizador, "
                + "DATE_FORMAT(o.fecha_creacion, '%Y-%m-%d %H:%i:%s') AS fecha_creacion, "
                + "DATE_FORMAT(o.fecha_resolucion, '%Y-%m-%d %H:%i:%s') AS fecha_resolucion "
                + "FROM ordenes o "
                + "INNER JOIN usuarios us ON o.id_solicitante = us.id_usuario "
                + "LEFT JOIN usuarios ua ON o.id_autorizador = ua.id_usuario "
                + "WHERE o.id_orden = ? LIMIT 1";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, idOrden);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return null;
                }
                return mapearOrden(rs, aesKey);
            }
        }
    }

    public List<DocumentoDTO> obtenerDocumentos(Connection conn, int idOrden) throws SQLException {
        String sql = "SELECT id_documento, id_orden, nombre_archivo, tipo_archivo, contenido "
                + "FROM documentos_orden WHERE id_orden = ? ORDER BY id_documento ASC";
        List<DocumentoDTO> docs = new ArrayList<>();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, idOrden);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    DocumentoDTO d = new DocumentoDTO();
                    d.setIdDocumento(rs.getInt("id_documento"));
                    d.setIdOrden(rs.getInt("id_orden"));
                    d.setNombreArchivo(rs.getString("nombre_archivo"));
                    d.setTipoArchivo(rs.getString("tipo_archivo"));
                    byte[] bytes = rs.getBytes("contenido");
                    d.setContenidoBase64(Base64.getEncoder().encodeToString(bytes));
                    docs.add(d);
                }
            }
        }
        return docs;
    }

    public void resolverOrden(Connection conn, int idOrden, int idAutorizador, String nuevoEstado, String firmaAutorizador)
            throws SQLException {
        String sql = "UPDATE ordenes SET estado = ?, id_autorizador = ?, firma_autorizador = ?, fecha_resolucion = NOW() "
                + "WHERE id_orden = ? AND estado = 'PENDIENTE'";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, nuevoEstado);
            ps.setInt(2, idAutorizador);
            ps.setString(3, firmaAutorizador);
            ps.setInt(4, idOrden);
            int rows = ps.executeUpdate();
            if (rows == 0) {
                throw new IllegalStateException("La orden ya fue resuelta o no existe.");
            }
        }
    }

    private OrdenDTO mapearOrden(ResultSet rs, String aesKey) throws SQLException, GeneralSecurityException {
        OrdenDTO dto = new OrdenDTO();
        dto.setIdOrden(rs.getInt("id_orden"));
        dto.setIdSolicitante(rs.getInt("id_solicitante"));
        dto.setNombreSolicitante(rs.getString("nombre_solicitante"));
        dto.setMonto(CifradoHibridoUtil.descifrarConAes(rs.getString("monto_cifrado"), aesKey));
        dto.setBeneficiario(CifradoHibridoUtil.descifrarConAes(rs.getString("beneficiario_cifrado"), aesKey));
        dto.setDescripcion(CifradoHibridoUtil.descifrarConAes(rs.getString("descripcion_cifrada"), aesKey));
        dto.setFirmaSolicitante(rs.getString("firma_solicitante"));
        dto.setEstado(rs.getString("estado"));
        int idAut = rs.getInt("id_autorizador");
        dto.setIdAutorizador(rs.wasNull() ? null : idAut);
        dto.setNombreAutorizador(rs.getString("nombre_autorizador"));
        dto.setFirmaAutorizador(rs.getString("firma_autorizador"));
        dto.setFechaCreacion(rs.getString("fecha_creacion"));
        dto.setFechaResolucion(rs.getString("fecha_resolucion"));
        return dto;
    }
}
