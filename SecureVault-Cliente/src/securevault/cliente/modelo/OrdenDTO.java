package securevault.cliente.modelo;

import java.util.List;

public class OrdenDTO {
    public int idOrden;
    public int idSolicitante;
    public String nombreSolicitante;
    public String monto;
    public String beneficiario;
    public String descripcion;
    public String firmaSolicitante;
    public String estado;
    public Integer idAutorizador;
    public String nombreAutorizador;
    public String firmaAutorizador;
    public String fechaCreacion;
    public String fechaResolucion;
    public List<DocumentoDTO> documentos;

    public String obtenerCadenaFirmaSolicitante() {
        return idSolicitante + "|" + monto + "|" + beneficiario + "|" + descripcion;
    }

    public String obtenerCadenaFirmaAutorizador(String decision) {
        return idOrden + "|" + decision + "|" + firmaSolicitante;
    }
}
