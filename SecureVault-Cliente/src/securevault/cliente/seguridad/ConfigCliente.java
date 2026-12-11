package securevault.cliente.seguridad;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Properties;

public class ConfigCliente {

    private static final String ARCHIVO_CONFIG = "cliente.properties";
    private final Properties props = new Properties();

    public ConfigCliente() throws IOException {
        File externo = new File(ARCHIVO_CONFIG);
        if (externo.exists()) {
            try (FileInputStream entrada = new FileInputStream(externo)) {
                props.load(entrada);
            }
        } else {
            try (InputStream recurso = ConfigCliente.class.getResourceAsStream(ARCHIVO_CONFIG)) {
                if (recurso == null) {
                    throw new IOException("No se encontró " + ARCHIVO_CONFIG);
                }
                props.load(recurso);
            }
        }
    }

    public String getProxyHost() {
        return props.getProperty("proxy.host", "127.0.0.1").trim();
    }

    public int getProxyPuerto() {
        return Integer.parseInt(props.getProperty("proxy.puerto", "5005").trim());
    }

    public String getLlavePublicaServidorBase64() {
        String base64 = props.getProperty("servidor.rsa.publica");
        if (base64 == null || base64.trim().isEmpty()) {
            throw new IllegalStateException("No se encontró servidor.rsa.publica en " + ARCHIVO_CONFIG);
        }
        return base64.trim();
    }

    public String getLlavePrivadaUsuarioBase64(String usuario) {
        String base64 = props.getProperty("usuario." + usuario + ".rsa.privada");
        if (base64 == null || base64.trim().isEmpty()) {
            throw new IllegalStateException("No se encontró la llave privada local para " + usuario + " en " + ARCHIVO_CONFIG);
        }
        return base64.trim();
    }
}
