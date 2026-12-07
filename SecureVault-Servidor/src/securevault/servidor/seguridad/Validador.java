package securevault.servidor.seguridad;

import java.util.regex.Pattern;

public final class Validador {

    private static final Pattern PATRON_USUARIO = Pattern.compile("^[a-zA-Z][a-zA-Z0-9._-]{4,29}$");
    private static final Pattern PATRON_MFA = Pattern.compile("^\\d{6}$");
    private static final Pattern PATRON_JWT = Pattern.compile("^[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+$");
    private static final String ESPECIALES_PASS = "!@#$%^&*._-+=?";

    private Validador() {}

    public static String validarUsuario(String raw) {
        if (raw == null) {
            throw new IllegalArgumentException("Formato de usuario inválido.");
        }
        String val = raw.trim();
        if (!PATRON_USUARIO.matcher(val).matches()
                || val.contains("..") || val.contains("__") || val.contains("--")) {
            throw new IllegalArgumentException("Formato de usuario inválido.");
        }
        return val;
    }

    public static void validarPassword(char[] pass) {
        if (pass == null || pass.length < 10 || pass.length > 64) {
            throw new IllegalArgumentException("La contraseña debe tener entre 10 y 64 caracteres.");
        }
        boolean mayus = false;
        boolean minus = false;
        boolean digito = false;
        boolean especial = false;
        for (char c : pass) {
            if (Character.isWhitespace(c) || c == '\0' || c < 32) {
                throw new IllegalArgumentException("Contraseña con espacios o caracteres de control.");
            }
            if (c >= 'A' && c <= 'Z') {
                mayus = true;
            } else if (c >= 'a' && c <= 'z') {
                minus = true;
            } else if (c >= '0' && c <= '9') {
                digito = true;
            } else if (ESPECIALES_PASS.indexOf(c) >= 0) {
                especial = true;
            } else {
                throw new IllegalArgumentException("Contraseña con carácter especial no permitido.");
            }
        }
        if (!mayus || !minus || !digito || !especial) {
            throw new IllegalArgumentException("Contraseña no cumple la política de complejidad.");
        }
    }

    public static String validarCodigoMfa(String raw) {
        if (raw == null || !PATRON_MFA.matcher(raw.trim()).matches()) {
            throw new IllegalArgumentException("Código MFA debe ser de 6 dígitos.");
        }
        return raw.trim();
    }

    public static boolean esJwtFormatoValido(String token) {
        return token != null && token.length() <= 2048 && PATRON_JWT.matcher(token).matches();
    }
}
