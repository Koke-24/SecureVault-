package securevault.cliente.seguridad;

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

    private final ConfigCliente config;

    public GestorLlaves() throws IOException {
        this(new ConfigCliente());
    }

    public GestorLlaves(ConfigCliente config) {
        this.config = config;
    }

    public String getProxyHost() {
        return config.getProxyHost();
    }

    public int getProxyPuerto() {
        return config.getProxyPuerto();
    }

    public PublicKey getLlavePublicaServidor() throws GeneralSecurityException {
        byte[] bytes = decodificarBase64(config.getLlavePublicaServidorBase64(), "llave pública del servidor");
        try {
            return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(bytes));
        } finally {
            limpiar(bytes);
        }
    }

    public String firmarConLlaveUsuario(String usuario, String datos) throws GeneralSecurityException {
        byte[] keyBytes = decodificarBase64(
                config.getLlavePrivadaUsuarioBase64(usuario),
                "llave privada local de " + usuario);
        try {
            PrivateKey priv = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(keyBytes));
            Signature sig = Signature.getInstance("SHA256withRSA");
            sig.initSign(priv);
            sig.update(datos.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(sig.sign());
        } catch (GeneralSecurityException ex) {
            throw new GeneralSecurityException(
                    "La llave privada local de " + usuario + " es inválida o está corrupta.", ex);
        } finally {
            limpiar(keyBytes);
        }
    }

    private byte[] decodificarBase64(String valorBase64, String descripcion) throws GeneralSecurityException {
        try {
            return Base64.getDecoder().decode(valorBase64);
        } catch (IllegalArgumentException ex) {
            throw new GeneralSecurityException("La " + descripcion + " es inválida o está corrupta.", ex);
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
        byte[] iv = Base64.getDecoder().decode(sobre.getIv());
        byte[] datos = Base64.getDecoder().decode(sobre.getDatosCifrados());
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
