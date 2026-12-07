package securevault.cliente.seguridad;

import java.util.regex.Pattern;

public final class Validador {

    private static final Pattern PATRON_USUARIO = Pattern.compile("^[a-zA-Z0-9._-]{3,50}$");
    private static final Pattern PATRON_MFA = Pattern.compile("^\\d{6}$");
    private static final Pattern PATRON_TEXTO = Pattern.compile("^[\\p{L}\\p{N}\\s.,;:()/#\\-_$]+$");

    private Validador() {}

    public static String validarUsuario(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            throw new IllegalArgumentException("El usuario es obligatorio.");
        }
        String val = raw.trim();
        if (!PATRON_USUARIO.matcher(val).matches()) {
            throw new IllegalArgumentException("Usuario inválido (3 a 50 caracteres alfanuméricos, '.', '_' o '-').");
        }
        return val;
    }

    public static void validarPassword(char[] pass) {
        if (pass == null || pass.length < 6 || pass.length > 100) {
            throw new IllegalArgumentException("La contraseña debe tener entre 6 y 100 caracteres.");
        }
        for (char c : pass) {
            if (c == '\0' || c == '\r' || c == '\n') {
                throw new IllegalArgumentException("La contraseña contiene caracteres no permitidos.");
            }
        }
    }

    public static String validarCodigoMfa(String raw) {
        if (raw == null || !PATRON_MFA.matcher(raw.trim()).matches()) {
            throw new IllegalArgumentException("El código MFA debe tener exactamente 6 dígitos.");
        }
        return raw.trim();
    }

    public static String validarMonto(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            throw new IllegalArgumentException("El monto es obligatorio.");
        }
        double val;
        try {
            val = Double.parseDouble(raw.trim());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("El monto debe ser numérico.");
        }
        if (val <= 0 || val > 100000000.00) {
            throw new IllegalArgumentException("El monto debe ser mayor a 0 y menor o igual a 100,000,000.00.");
        }
        return String.format(java.util.Locale.US, "%.2f", val);
    }

    public static String validarTexto(String raw, String campo, int min, int max) {
        if (raw == null || raw.trim().isEmpty()) {
            throw new IllegalArgumentException(campo + " es obligatorio.");
        }
        String val = raw.trim();
        if (val.length() < min || val.length() > max) {
            throw new IllegalArgumentException(campo + " debe tener entre " + min + " y " + max + " caracteres.");
        }
        if (!PATRON_TEXTO.matcher(val).matches()) {
            throw new IllegalArgumentException(campo + " contiene caracteres no permitidos.");
        }
        return val;
    }

    public static String validarTokenFormato(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            throw new IllegalArgumentException("El token es obligatorio.");
        }
        String val = raw.trim();
        if (val.length() > 2048 || !val.matches("^[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+$")) {
            throw new IllegalArgumentException("Formato de token JWT inválido.");
        }
        return val;
    }
}
