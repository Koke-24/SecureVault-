package securevault.servidor.core;

import java.io.FileInputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Base64;
import java.util.Properties;
import securevault.servidor.seguridad.CifradoHibridoUtil;

/**
 * Carga la configuración del Servidor Central desde servidor.properties y variables de entorno.
 */
public class ConfigServidor {

    private static final String ARCHIVO_CONFIG = "servidor.properties";
    private final Properties props = new Properties();

    public ConfigServidor() throws IOException {
        java.io.File externo = new java.io.File(ARCHIVO_CONFIG);
        if (externo.exists()) {
            try (FileInputStream in = new FileInputStream(externo)) {
                props.load(in);
            }
        } else {
            try (java.io.InputStream in = ConfigServidor.class.getResourceAsStream(ARCHIVO_CONFIG)) {
                if (in == null) {
                    throw new IOException("No se encontró " + ARCHIVO_CONFIG);
                }
                props.load(in);
            }
        }
        validarConfiguracionSeguridad();
    }

    public int getPuerto() {
        return Integer.parseInt(props.getProperty("servidor.puerto", "5006").trim());
    }

    public String getDbUrl() {
        return props.getProperty("db.url", "").trim();
    }

    public String getDbUsuario() {
        return props.getProperty("db.usuario", "").trim();
    }

    public String getDbClave() {
        return props.getProperty("db.clave", "").trim();
    }

    public String getHostBind() {
        String env = System.getenv("SECUREVAULT_HOST_BIND");
        if (env != null && !env.trim().isEmpty()) {
            return env.trim();
        }
        return props.getProperty("servidor.hostBind", "127.0.0.1").trim();
    }

    public String getProxyAccessKeyId() {
        return props.getProperty("proxy.accessKeyId", "PROXY-SV-01").trim();
    }

    public String getProxyPsk() {
        String env = System.getenv("SECUREVAULT_PROXY_PSK");
        if (env != null && !env.trim().isEmpty()) {
            return env.trim();
        }
        return props.getProperty("proxy.psk", "").trim();
    }

    public String getJwtSecret() {
        String env = System.getenv("SECUREVAULT_JWT_SECRET");
        if (env != null && !env.trim().isEmpty()) {
            return env.trim();
        }
        return props.getProperty("jwt.secret", "").trim();
    }

    public long getJwtExpiracionMinutos() {
        return Long.parseLong(props.getProperty("jwt.expiracionMinutos", "30").trim());
    }

    public String getAesReposoKey() {
        String env = System.getenv("SECUREVAULT_AES_KEY");
        if (env != null && !env.trim().isEmpty()) {
            return env.trim();
        }
        return props.getProperty("aes.reposo.key", "").trim();
    }

    public PrivateKey getLlavePrivadaServidor() throws GeneralSecurityException {
        return CifradoHibridoUtil.cargarLlavePrivada(props.getProperty("servidor.rsa.privada", ""));
    }

    public PublicKey getLlavePublicaUsuario(String usuario) throws GeneralSecurityException {
        String base64 = props.getProperty("usuario." + usuario + ".rsa.publica");
        if (base64 == null || base64.trim().isEmpty()) {
            return null;
        }
        return CifradoHibridoUtil.cargarLlavePublica(base64);
    }

    private void validarConfiguracionSeguridad() {
        validarSecreto("proxy.psk / SECUREVAULT_PROXY_PSK", getProxyPsk(), 16);
        validarSecreto("jwt.secret / SECUREVAULT_JWT_SECRET", getJwtSecret(), 32);
        String aesKey = getAesReposoKey();
        validarSecreto("aes.reposo.key / SECUREVAULT_AES_KEY", aesKey, 32);
        byte[] aesBytes = Base64.getDecoder().decode(aesKey);
        if (aesBytes.length != 32) {
            throw new IllegalStateException("La clave aes.reposo.key debe ser AES-256 (32 bytes en Base64).");
        }
        String rsaPrivada = props.getProperty("servidor.rsa.privada", "").trim();
        validarSecreto("servidor.rsa.privada", rsaPrivada, 64);
    }

    private void validarSecreto(String nombre, String valor, int longitudMinima) {
        if (valor == null || valor.isEmpty() || valor.contains("<") || valor.contains(">") || valor.length() < longitudMinima) {
            throw new IllegalStateException("Configuración inválida o incompleta para " + nombre);
        }
    }

    public boolean isSmtpHabilitado() {
        String env = System.getenv("SECUREVAULT_SMTP_ENABLED");
        if (env != null && !env.trim().isEmpty()) {
            return Boolean.parseBoolean(env.trim());
        }
        return Boolean.parseBoolean(props.getProperty("smtp.habilitado", "false").trim());
    }

    public boolean isMfaMostrarEnConsola() {
        String env = System.getenv("SECUREVAULT_MFA_CONSOLA");
        if (env != null && !env.trim().isEmpty()) {
            return Boolean.parseBoolean(env.trim());
        }
        return Boolean.parseBoolean(props.getProperty("mfa.mostrarEnConsola", "false").trim());
    }

    public String getSmtpHost() {
        String env = System.getenv("SECUREVAULT_SMTP_HOST");
        return (env != null && !env.trim().isEmpty()) ? env.trim() : props.getProperty("smtp.host", "smtp.gmail.com").trim();
    }

    public String getSmtpPuerto() {
        String env = System.getenv("SECUREVAULT_SMTP_PORT");
        return (env != null && !env.trim().isEmpty()) ? env.trim() : props.getProperty("smtp.puerto", "587").trim();
    }

    public String getSmtpRemitente() {
        String env = System.getenv("SECUREVAULT_SMTP_USER");
        return (env != null && !env.trim().isEmpty()) ? env.trim() : props.getProperty("smtp.remitente", "").trim();
    }

    public char[] getSmtpClave() {
        String env = System.getenv("SECUREVAULT_SMTP_PASS");
        if (env != null && !env.trim().isEmpty()) {
            return env.trim().toCharArray();
        }
        return props.getProperty("smtp.clave", "").trim().toCharArray();
    }
}
