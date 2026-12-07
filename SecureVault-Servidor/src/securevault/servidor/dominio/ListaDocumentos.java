package securevault.servidor.dominio;

import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import securevault.servidor.modelo.DocumentoDTO;

/**
 * Primitiva de dominio inmutable que valida de 1 a 5 documentos de respaldo.
 */
public final class ListaDocumentos {

    private static final Set<String> EXTENSIONES_PERMITIDAS = new HashSet<>(
            Arrays.asList("pdf", "jpg", "jpeg", "png")
    );
    private static final int MAX_BYTES_ARCHIVO = 2 * 1024 * 1024; // 2 MB por documento
    private final List<DocumentoDTO> documentos;

    public ListaDocumentos(List<DocumentoDTO> docs) {
        if (docs == null || docs.isEmpty() || docs.size() > 5) {
            throw new IllegalArgumentException("Debe adjuntar entre 1 y 5 documentos de respaldo.");
        }
        for (DocumentoDTO d : docs) {
            if (d == null || d.nombreArchivo == null || d.nombreArchivo.trim().isEmpty()) {
                throw new IllegalArgumentException("Nombre de documento inválido.");
            }
            if (d.contenidoBase64 == null || d.contenidoBase64.trim().isEmpty()) {
                throw new IllegalArgumentException("El documento " + d.nombreArchivo + " está vacío.");
            }
            String ext = obtenerExtension(d.nombreArchivo);
            if (!EXTENSIONES_PERMITIDAS.contains(ext)) {
                throw new IllegalArgumentException("Extensión no permitida en " + d.nombreArchivo + ". Use PDF, JPG o PNG.");
            }
            byte[] decoded = Base64.getDecoder().decode(d.contenidoBase64);
            if (decoded.length == 0 || decoded.length > MAX_BYTES_ARCHIVO) {
                throw new IllegalArgumentException("El documento " + d.nombreArchivo + " excede el tamaño máximo de 2 MB.");
            }
            d.tipoArchivo = ext;
        }
        this.documentos = Collections.unmodifiableList(docs);
    }

    public List<DocumentoDTO> getDocumentos() {
        return documentos;
    }

    private String obtenerExtension(String nombre) {
        int idx = nombre.lastIndexOf('.');
        if (idx < 0 || idx == nombre.length() - 1) {
            return "";
        }
        return nombre.substring(idx + 1).toLowerCase();
    }
}
