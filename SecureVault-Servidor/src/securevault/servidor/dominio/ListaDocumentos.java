package securevault.servidor.dominio;

import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import securevault.servidor.modelo.DocumentoDTO;

/**
 * Primitiva de dominio inmutable que valida de 1 a 5 documentos de respaldo (nombre, tamaño y magic bytes).
 */
public final class ListaDocumentos {

    private static final Set<String> EXTENSIONES_PERMITIDAS = new HashSet<>(
            Arrays.asList("pdf", "jpg", "jpeg", "png")
    );
    private static final int MAX_BYTES_ARCHIVO = 2 * 1024 * 1024;
    private final List<DocumentoDTO> documentos;

    public ListaDocumentos(List<DocumentoDTO> docs) {
        if (docs == null || docs.isEmpty() || docs.size() > 5) {
            throw new IllegalArgumentException("Debe adjuntar entre 1 y 5 documentos de respaldo.");
        }
        for (DocumentoDTO documento : docs) {
            validarDocumento(documento);
        }
        this.documentos = Collections.unmodifiableList(docs);
    }

    public List<DocumentoDTO> getDocumentos() {
        return documentos;
    }

    private void validarDocumento(DocumentoDTO documento) {
        if (documento == null || documento.getNombreArchivo() == null || documento.getNombreArchivo().trim().isEmpty()) {
            throw new IllegalArgumentException("Nombre de documento inválido.");
        }
        String nombreLimpio = documento.getNombreArchivo().trim();
        if (nombreLimpio.length() > 120 || nombreLimpio.contains("..")
                || nombreLimpio.contains("/") || nombreLimpio.contains("\\")) {
            throw new IllegalArgumentException("Nombre de documento con ruta o longitud no permitida.");
        }
        if (documento.getContenidoBase64() == null || documento.getContenidoBase64().trim().isEmpty()) {
            throw new IllegalArgumentException("El documento " + nombreLimpio + " está vacío.");
        }

        String extension = obtenerExtension(nombreLimpio);
        if (!EXTENSIONES_PERMITIDAS.contains(extension)) {
            throw new IllegalArgumentException("Extensión no permitida en " + nombreLimpio + ". Use PDF, JPG o PNG.");
        }

        byte[] contenido = Base64.getDecoder().decode(documento.getContenidoBase64());
        if (contenido.length == 0 || contenido.length > MAX_BYTES_ARCHIVO) {
            throw new IllegalArgumentException("El documento " + nombreLimpio + " excede el tamaño máximo de 2 MB.");
        }
        if (!coincideFirmaBinaria(contenido, extension)) {
            throw new IllegalArgumentException(
                    "El contenido de " + nombreLimpio + " no corresponde al formato " + extension.toUpperCase() + ".");
        }
        documento.setNombreArchivo(nombreLimpio);
        documento.setTipoArchivo(extension);
    }

    private boolean coincideFirmaBinaria(byte[] bytes, String extension) {
        if ("pdf".equals(extension)) {
            return bytes.length >= 5
                    && bytes[0] == 0x25 && bytes[1] == 0x50 && bytes[2] == 0x44
                    && bytes[3] == 0x46 && bytes[4] == 0x2D;
        }
        if ("png".equals(extension)) {
            return bytes.length >= 4
                    && (bytes[0] & 0xFF) == 0x89 && bytes[1] == 0x50
                    && bytes[2] == 0x4E && bytes[3] == 0x47;
        }
        return bytes.length >= 3
                && (bytes[0] & 0xFF) == 0xFF
                && (bytes[1] & 0xFF) == 0xD8
                && (bytes[2] & 0xFF) == 0xFF;
    }

    private String obtenerExtension(String nombre) {
        int indice = nombre.lastIndexOf('.');
        if (indice < 0 || indice == nombre.length() - 1) {
            return "";
        }
        return nombre.substring(indice + 1).toLowerCase();
    }
}
