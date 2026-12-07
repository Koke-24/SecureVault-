package securevault.servidor.seguridad;

import java.util.regex.Pattern;

public final class Validador {

    private static final Pattern PATRON_USUARIO = Pattern.compile("^[a-zA-Z0-9._-]{3,50}$");
    private static final Pattern PATRON_MFA = Pattern.compile("^\\d{6}$");
    private static final Pattern PATRON_JWT = Pattern.compile("^[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+$");

    private Validador() {}

    public static String validarUsuario(String raw) {
        if (raw == null || !PATRON_USUARIO.matcher(raw.trim()).matches()) {
            throw new IllegalArgumentException("Formato de usuario inválido.");
        }
        return raw.trim();
    }

    public static void validarPassword(char[] pass) {
        if (pass == null || pass.length < 6 || pass.length > 100) {
            throw new IllegalArgumentException("Longitud de contraseña inválida.");
        }
        for (char c : pass) {
            if (c == '\0' || c == '\r' || c == '\n') {
                throw new IllegalArgumentException("Contraseña con caracteres no permitidos.");
            }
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
