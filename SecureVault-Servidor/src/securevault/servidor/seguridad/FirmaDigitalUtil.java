package securevault.servidor.seguridad;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Base64;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Utilidad para firmas digitales (SHA256withRSA), HMAC-SHA256 y hashes SHA-256.
 */
public class FirmaDigitalUtil {

    public static String sha256Hex(String datos) throws GeneralSecurityException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] hash = digest.digest(datos.getBytes(StandardCharsets.UTF_8));
        return bytesToHex(hash);
    }

    public static String generarHmacHex(String datos, String secreto) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secreto.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        return bytesToHex(mac.doFinal(datos.getBytes(StandardCharsets.UTF_8)));
    }

    public static boolean verificarHmacHex(String datos, String secreto, String hmacRecibido) throws GeneralSecurityException {
        if (hmacRecibido == null) {
            return false;
        }
        String esperado = generarHmacHex(datos, secreto);
        return MessageDigest.isEqual(
                esperado.getBytes(StandardCharsets.UTF_8),
                hmacRecibido.getBytes(StandardCharsets.UTF_8));
    }

    public static String firmarRSA(String datos, PrivateKey llavePrivada) throws GeneralSecurityException {
        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(llavePrivada);
        sig.update(datos.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(sig.sign());
    }

    public static boolean verificarRSA(String datos, String firmaBase64, PublicKey llavePublica) {
        try {
            if (firmaBase64 == null || firmaBase64.trim().isEmpty()) {
                return false;
            }
            Signature sig = Signature.getInstance("SHA256withRSA");
            sig.initVerify(llavePublica);
            sig.update(datos.getBytes(StandardCharsets.UTF_8));
            return sig.verify(Base64.getDecoder().decode(firmaBase64));
        } catch (java.security.GeneralSecurityException | IllegalArgumentException ex) {
            System.err.println("[FIRMA] Error verificando firma RSA: " + ex.getMessage());
            return false;
        }
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            String hex = Integer.toHexString(0xff & b);
            if (hex.length() == 1) {
                sb.append('0');
            }
            sb.append(hex);
        }
        return sb.toString();
    }
}
