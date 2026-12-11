package securevault.cliente.seguridad;

import java.io.FileInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.Properties;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import securevault.cliente.modelo.SobreHibrido;

/**
 * Gestiona las llaves locales del cliente desde cliente.properties,
 * el cifrado híbrido (RSA + AES/IV), firmas SHA256withRSA y limpieza Read-Once.
 */
public class GestorLlaves {

    private static final String ARCHIVO_CONFIG = "cliente.properties";
    private final Properties props = new Properties();

    public GestorLlaves() throws IOException {
        java.io.File externo = new java.io.File(ARCHIVO_CONFIG);
        if (externo.exists()) {
            try (FileInputStream in = new FileInputStream(externo)) {
                props.load(in);
            }
        } else {
            try (java.io.InputStream in = GestorLlaves.class.getResourceAsStream(ARCHIVO_CONFIG)) {
                if (in == null) {
                    throw new IOException("No se encontró " + ARCHIVO_CONFIG);
                }
                props.load(in);
            }
        }
    }

    public String getProxyHost() {
        return props.getProperty("proxy.host", "127.0.0.1").trim();
    }

    public int getProxyPuerto() {
        return Integer.parseInt(props.getProperty("proxy.puerto", "5005").trim());
    }

    public PublicKey getLlavePublicaServidor() throws GeneralSecurityException {
        byte[] bytes = Base64.getDecoder().decode(props.getProperty("servidor.rsa.publica").trim());
        try {
            return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(bytes));
        } finally {
            limpiar(bytes);
        }
    }

    public String firmarConLlaveUsuario(String usuario, String datos) throws GeneralSecurityException {
        String propKey = "usuario." + usuario + ".rsa.privada";
        String b64 = props.getProperty(propKey);
        if (b64 == null || b64.trim().isEmpty()) {
            throw new IllegalStateException("No se encontró la llave privada local para " + usuario + " en " + ARCHIVO_CONFIG);
        }
        byte[] keyBytes = Base64.getDecoder().decode(b64.trim());
        try {
            PrivateKey priv = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(keyBytes));
            Signature sig = Signature.getInstance("SHA256withRSA");
            sig.initSign(priv);
            sig.update(datos.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(sig.sign());
        } finally {
            limpiar(keyBytes);
        }
    }

    public byte[] generarClaveAesEfimera() throws GeneralSecurityException {
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(256);
        SecretKey key = kg.generateKey();
        return key.getEncoded();
    }

    public SobreHibrido cifrarHibridoParaServidor(String textoPlano) throws GeneralSecurityException {
        PublicKey pubServidor = getLlavePublicaServidor();
        byte[] aesBytes = generarClaveAesEfimera();
        byte[] iv = new byte[16];
        new SecureRandom().nextBytes(iv);

        try {
            Cipher aesCipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            aesCipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(aesBytes, "AES"), new IvParameterSpec(iv));
            byte[] datosCifrados = aesCipher.doFinal(textoPlano.getBytes(StandardCharsets.UTF_8));

            Cipher rsaCipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
            rsaCipher.init(Cipher.ENCRYPT_MODE, pubServidor);
            byte[] llaveCifrada = rsaCipher.doFinal(aesBytes);

            return new SobreHibrido(
                    Base64.getEncoder().encodeToString(llaveCifrada),
                    Base64.getEncoder().encodeToString(iv),
                    Base64.getEncoder().encodeToString(datosCifrados)
            );
        } finally {
            limpiar(aesBytes);
            limpiar(iv);
        }
    }

    public String descifrarRespuestaAes(SobreHibrido sobre, byte[] aesBytes) throws GeneralSecurityException {
        byte[] iv = Base64.getDecoder().decode(sobre.iv);
        byte[] datos = Base64.getDecoder().decode(sobre.datosCifrados);
        try {
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(aesBytes, "AES"), new IvParameterSpec(iv));
            return new String(cipher.doFinal(datos), StandardCharsets.UTF_8);
        } finally {
            limpiar(iv);
        }
    }

    public static String sha256Hex(String datos) throws GeneralSecurityException {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] hash = md.digest(datos.getBytes(StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder(hash.length * 2);
        for (byte b : hash) {
            String hex = Integer.toHexString(0xff & b);
            if (hex.length() == 1) {
                sb.append('0');
            }
            sb.append(hex);
        }
        return sb.toString();
    }

    public static void limpiar(char[] datos) {
        if (datos != null) {
            Arrays.fill(datos, '\0');
        }
    }

    public static void limpiar(byte[] datos) {
        if (datos != null) {
            Arrays.fill(datos, (byte) 0);
        }
    }
}
