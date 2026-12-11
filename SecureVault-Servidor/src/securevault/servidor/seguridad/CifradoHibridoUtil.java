package securevault.servidor.seguridad;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Utilidad de cifrado híbrido (RSA + AES/CBC/PKCS5Padding + IV) y cifrado AES en reposo.
 */
public class CifradoHibridoUtil {

    private static final String ALG_RSA = "RSA/ECB/PKCS1Padding";
    private static final String ALG_AES = "AES/CBC/PKCS5Padding";

    public static PublicKey cargarLlavePublica(String base64) throws GeneralSecurityException {
        byte[] bytes = Base64.getDecoder().decode(base64.trim());
        try {
            return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(bytes));
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    public static PrivateKey cargarLlavePrivada(String base64) throws GeneralSecurityException {
        byte[] bytes = Base64.getDecoder().decode(base64.trim());
        try {
            return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(bytes));
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    public static String[] cifrarHibrido(String textoPlano, PublicKey llavePublicaDestino) throws GeneralSecurityException {
        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(256);
        SecretKey aesKey = keyGen.generateKey();
        byte[] aesBytes = aesKey.getEncoded();

        byte[] iv = new byte[16];
        new SecureRandom().nextBytes(iv);

        try {
            Cipher aesCipher = Cipher.getInstance(ALG_AES);
            aesCipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(aesBytes, "AES"), new IvParameterSpec(iv));
            byte[] datosCifrados = aesCipher.doFinal(textoPlano.getBytes(StandardCharsets.UTF_8));

            Cipher rsaCipher = Cipher.getInstance(ALG_RSA);
            rsaCipher.init(Cipher.ENCRYPT_MODE, llavePublicaDestino);
            byte[] llaveCifrada = rsaCipher.doFinal(aesBytes);

            return new String[]{
                Base64.getEncoder().encodeToString(llaveCifrada),
                Base64.getEncoder().encodeToString(iv),
                Base64.getEncoder().encodeToString(datosCifrados)
            };
        } finally {
            Arrays.fill(aesBytes, (byte) 0);
            Arrays.fill(iv, (byte) 0);
        }
    }

    public static String descifrarHibrido(String llaveAesCifradaB64, String ivB64, String datosCifradosB64, PrivateKey llavePrivada) throws GeneralSecurityException {
        byte[] llaveCifrada = Base64.getDecoder().decode(llaveAesCifradaB64);
        byte[] iv = Base64.getDecoder().decode(ivB64);
        byte[] datosCifrados = Base64.getDecoder().decode(datosCifradosB64);

        Cipher rsaCipher = Cipher.getInstance(ALG_RSA);
        rsaCipher.init(Cipher.DECRYPT_MODE, llavePrivada);
        byte[] aesBytes = rsaCipher.doFinal(llaveCifrada);

        try {
            Cipher aesCipher = Cipher.getInstance(ALG_AES);
            aesCipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(aesBytes, "AES"), new IvParameterSpec(iv));
            byte[] plano = aesCipher.doFinal(datosCifrados);
            return new String(plano, StandardCharsets.UTF_8);
        } finally {
            Arrays.fill(aesBytes, (byte) 0);
            Arrays.fill(iv, (byte) 0);
        }
    }

    public static String cifrarConAes(String textoPlano, String claveAesB64) throws GeneralSecurityException {
        byte[] aesBytes = Base64.getDecoder().decode(claveAesB64.trim());
        byte[] iv = new byte[16];
        new SecureRandom().nextBytes(iv);
        try {
            Cipher cipher = Cipher.getInstance(ALG_AES);
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(aesBytes, "AES"), new IvParameterSpec(iv));
            byte[] cifrado = cipher.doFinal(textoPlano.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(iv) + ":" + Base64.getEncoder().encodeToString(cifrado);
        } finally {
            Arrays.fill(aesBytes, (byte) 0);
            Arrays.fill(iv, (byte) 0);
        }
    }

    public static String descifrarConAes(String ivYCifrado, String claveAesB64) throws GeneralSecurityException {
        String[] partes = ivYCifrado.split(":", 2);
        if (partes.length != 2) {
            throw new IllegalArgumentException("Formato cifrado AES inválido");
        }
        byte[] aesBytes = Base64.getDecoder().decode(claveAesB64.trim());
        byte[] iv = Base64.getDecoder().decode(partes[0]);
        byte[] cifrado = Base64.getDecoder().decode(partes[1]);
        try {
            Cipher cipher = Cipher.getInstance(ALG_AES);
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(aesBytes, "AES"), new IvParameterSpec(iv));
            return new String(cipher.doFinal(cifrado), StandardCharsets.UTF_8);
        } finally {
            Arrays.fill(aesBytes, (byte) 0);
            Arrays.fill(iv, (byte) 0);
        }
    }
}
