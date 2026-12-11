package securevault.servidor.seguridad;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 * Utilidad para hash de contraseñas con PBKDF2WithHmacSHA256 y comparación en tiempo constante.
 */
public class HashPassword {

    private static final int ITERACIONES = 120000;
    private static final int BITS_HASH = 256;
    private static final int BYTES_SALT = 16;

    public static String generarSalt() {
        byte[] salt = new byte[BYTES_SALT];
        new SecureRandom().nextBytes(salt);
        try {
            return Base64.getEncoder().encodeToString(salt);
        } finally {
            ReadOnceUtil.limpiar(salt);
        }
    }

    public static String hashear(char[] clave, String saltBase64) throws GeneralSecurityException {
        byte[] salt = Base64.getDecoder().decode(saltBase64);
        PBEKeySpec spec = new PBEKeySpec(clave, salt, ITERACIONES, BITS_HASH);
        byte[] hashGenerado = null;
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            hashGenerado = factory.generateSecret(spec).getEncoded();
            return Base64.getEncoder().encodeToString(hashGenerado);
        } finally {
            spec.clearPassword();
            ReadOnceUtil.limpiar(salt);
            ReadOnceUtil.limpiar(hashGenerado);
        }
    }

    public static boolean verificar(char[] clave, String saltBase64, String hashGuardado) throws GeneralSecurityException {
        String calculado = hashear(clave, saltBase64);
        return MessageDigest.isEqual(
                calculado.getBytes(StandardCharsets.UTF_8),
                hashGuardado.getBytes(StandardCharsets.UTF_8));
    }
}
