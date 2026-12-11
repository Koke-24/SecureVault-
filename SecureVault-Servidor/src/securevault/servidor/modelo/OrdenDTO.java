package securevault.servidor.modelo;

import java.util.List;

public class OrdenDTO {

    private int idOrden;
    private int idSolicitante;
    private String nombreSolicitante;
    private String monto;
    private String beneficiario;
    private String descripcion;
    private String firmaSolicitante;
    private String estado;
    private Integer idAutorizador;
    private String nombreAutorizador;
    private String firmaAutorizador;
    private String fechaCreacion;
    private String fechaResolucion;
    private List<DocumentoDTO> documentos;

    public int getIdOrden() {
        return idOrden;
    }

    public void setIdOrden(int idOrden) {
        this.idOrden = idOrden;
    }

    public int getIdSolicitante() {
        return idSolicitante;
    }

    public void setIdSolicitante(int idSolicitante) {
        this.idSolicitante = idSolicitante;
    }

    public String getNombreSolicitante() {
        return nombreSolicitante;
    }

    public void setNombreSolicitante(String nombreSolicitante) {
        this.nombreSolicitante = nombreSolicitante;
    }

    public String getMonto() {
        return monto;
    }

    public void setMonto(String monto) {
        this.monto = monto;
    }

    public String getBeneficiario() {
        return beneficiario;
    }

    public void setBeneficiario(String beneficiario) {
        this.beneficiario = beneficiario;
    }

    public String getDescripcion() {
        return descripcion;
    }

    public void setDescripcion(String descripcion) {
        this.descripcion = descripcion;
    }

    public String getFirmaSolicitante() {
        return firmaSolicitante;
    }

    public void setFirmaSolicitante(String firmaSolicitante) {
        this.firmaSolicitante = firmaSolicitante;
    }

    public String getEstado() {
        return estado;
    }

    public void setEstado(String estado) {
        this.estado = estado;
    }

    public Integer getIdAutorizador() {
        return idAutorizador;
    }

    public void setIdAutorizador(Integer idAutorizador) {
        this.idAutorizador = idAutorizador;
    }

    public String getNombreAutorizador() {
        return nombreAutorizador;
    }

    public void setNombreAutorizador(String nombreAutorizador) {
        this.nombreAutorizador = nombreAutorizador;
    }

    public String getFirmaAutorizador() {
        return firmaAutorizador;
    }

    public void setFirmaAutorizador(String firmaAutorizador) {
        this.firmaAutorizador = firmaAutorizador;
    }

    public String getFechaCreacion() {
        return fechaCreacion;
    }

    public void setFechaCreacion(String fechaCreacion) {
        this.fechaCreacion = fechaCreacion;
    }

    public String getFechaResolucion() {
        return fechaResolucion;
    }

    public void setFechaResolucion(String fechaResolucion) {
        this.fechaResolucion = fechaResolucion;
    }

    public List<DocumentoDTO> getDocumentos() {
        return documentos;
    }

    public void setDocumentos(List<DocumentoDTO> documentos) {
        this.documentos = documentos;
    }

    public String obtenerCadenaFirmaSolicitante() {
        return idSolicitante + "|" + monto + "|" + beneficiario + "|" + descripcion;
    }

    public String obtenerCadenaFirmaAutorizador(String decision) {
        return idOrden + "|" + decision + "|" + firmaSolicitante;
    }
}
