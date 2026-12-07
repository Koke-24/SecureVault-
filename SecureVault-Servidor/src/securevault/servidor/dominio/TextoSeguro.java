package securevault.servidor.dominio;

import java.util.regex.Pattern;

/**
 * Primitiva de dominio inmutable para textos de negocio validados (beneficiario, descripción).
 */
public final class TextoSeguro {

    private static final Pattern PATRON_SEGURO = Pattern.compile("^[\\p{L}\\p{N}\\s.,;:()/#\\-_$]{2,500}$");
    private final String valor;

    public TextoSeguro(String raw, String nombreCampo, int minLen, int maxLen) {
        if (raw == null) {
            throw new IllegalArgumentException(nombreCampo + " es obligatorio.");
        }
        String limpio = raw.trim();
        if (limpio.length() < minLen || limpio.length() > maxLen) {
            throw new IllegalArgumentException(nombreCampo + " debe tener entre " + minLen + " y " + maxLen + " caracteres.");
        }
        if (!PATRON_SEGURO.matcher(limpio).matches()) {
            throw new IllegalArgumentException(nombreCampo + " contiene caracteres no permitidos.");
        }
        this.valor = limpio;
    }

    public String getValor() {
        return valor;
    }
}
