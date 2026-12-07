/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.servidor.seguridad;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 *
 * @author totea
 */
public class HashPassword {
    
    private static final int ITERACIONES = 120000;
    private static final int BITS_HASH = 256;
    private static final int BYTES_SALT = 16;

    public static String generarSalt() {
        byte[] salt = new byte[BYTES_SALT];
        new SecureRandom().nextBytes(salt);
        return Base64.getEncoder().encodeToString(salt);
    }

    public static String hashear(char[] clave, String saltBase64) throws Exception {
        byte[] salt = Base64.getDecoder().decode(saltBase64);
        PBEKeySpec spec = new PBEKeySpec(clave, salt, ITERACIONES, BITS_HASH);
        try {
            SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            return Base64.getEncoder().encodeToString(f.generateSecret(spec).getEncoded());
        } finally {
            spec.clearPassword();
        }
    }

    public static boolean verificar(char[] clave, String saltBase64, String hashGuardado) throws Exception {
        String calculado = hashear(clave, saltBase64);
        return MessageDigest.isEqual(calculado.getBytes("UTF-8"), hashGuardado.getBytes("UTF-8"));
    }
}
