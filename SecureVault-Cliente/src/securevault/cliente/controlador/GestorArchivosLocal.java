package securevault.cliente.controlador;

import java.awt.Desktop;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.Base64;
import securevault.cliente.modelo.DocumentoDTO;

public final class GestorArchivosLocal {

    private GestorArchivosLocal() {}

    public static DocumentoDTO leerDocumentoBase64(File archivo, int maxBytes) throws IOException {
        byte[] bytes = Files.readAllBytes(archivo.toPath());
        if (bytes.length == 0 || bytes.length > maxBytes) {
            throw new IllegalArgumentException("El archivo debe pesar entre 1 byte y 2 MB.");
        }
        DocumentoDTO doc = new DocumentoDTO();
        doc.setNombreArchivo(archivo.getName());
        doc.setContenidoBase64(Base64.getEncoder().encodeToString(bytes));
        return doc;
    }

    public static String abrirDocumentoTemporal(DocumentoDTO doc) throws IOException {
        byte[] bytes = Base64.getDecoder().decode(doc.getContenidoBase64());
        String nombreBase = new File(doc.getNombreArchivo()).getName().replaceAll("[^a-zA-Z0-9._-]", "_");
        File archivoTemporal = File.createTempFile("sv_doc_" + doc.getIdDocumento() + "_", "_" + nombreBase);
        archivoTemporal.deleteOnExit();
        Files.write(archivoTemporal.toPath(), bytes);
        if (Desktop.isDesktopSupported()) {
            Desktop.getDesktop().open(archivoTemporal);
            return null;
        }
        return archivoTemporal.getAbsolutePath();
    }
}
