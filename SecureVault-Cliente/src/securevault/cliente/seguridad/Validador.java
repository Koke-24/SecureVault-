package securevault.cliente.seguridad;

import java.util.regex.Pattern;

public final class Validador {

    private static final Pattern PATRON_USUARIO = Pattern.compile("^[a-zA-Z][a-zA-Z0-9._-]{4,29}$");
    private static final Pattern PATRON_MFA = Pattern.compile("^\\d{6}$");
    private static final Pattern PATRON_TEXTO = Pattern.compile("^[\\p{L}\\p{N}\\s.,;:()/#\\-_$]+$");
    private static final String ESPECIALES_PASS = "!@#$%^&*._-+=?";

    private Validador() {}

    public static String validarUsuario(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            throw new IllegalArgumentException("El usuario es obligatorio.");
        }
        String val = raw.trim();
        if (!PATRON_USUARIO.matcher(val).matches()
                || val.contains("..") || val.contains("__") || val.contains("--")) {
            throw new IllegalArgumentException(
                    "Usuario inválido: 5 a 30 caracteres, debe iniciar con letra y usar solo letras, números, '.', '_' o '-'.");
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
                throw new IllegalArgumentException("La contraseña no puede contener espacios ni caracteres de control.");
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
                throw new IllegalArgumentException("La contraseña contiene un carácter especial no permitido.");
            }
        }
        if (!mayus || !minus || !digito || !especial) {
            throw new IllegalArgumentException(
                    "La contraseña debe incluir mayúscula, minúscula, número y carácter especial (" + ESPECIALES_PASS + ").");
        }
    }

    public static String validarCodigoMfa(char[] raw) {
        if (raw == null || raw.length != 6) {
            throw new IllegalArgumentException("El código MFA debe tener exactamente 6 dígitos.");
        }
        for (char c : raw) {
            if (c < '0' || c > '9') {
                throw new IllegalArgumentException("El código MFA debe tener exactamente 6 dígitos.");
            }
        }
        return new String(raw);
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
