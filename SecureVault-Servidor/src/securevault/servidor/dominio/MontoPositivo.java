package securevault.servidor.dominio;

import java.math.BigDecimal;
import java.math.RoundingMode;

/**
 * Primitiva de dominio inmutable para montos financieros positivos.
 */
public final class MontoPositivo {

    private final BigDecimal valor;

    public MontoPositivo(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            throw new IllegalArgumentException("El monto es obligatorio.");
        }
        BigDecimal parsed;
        try {
            parsed = new BigDecimal(raw.trim());
        } catch (NumberFormatException ex) {
            throw new IllegalArgumentException("El monto debe ser numérico.");
        }
        if (parsed.compareTo(BigDecimal.ZERO) <= 0) {
            throw new IllegalArgumentException("El monto debe ser mayor a cero.");
        }
        if (parsed.compareTo(new BigDecimal("100000000.00")) > 0) {
            throw new IllegalArgumentException("El monto excede el límite máximo permitido.");
        }
        this.valor = parsed.setScale(2, RoundingMode.HALF_UP);
    }

    public String getValorFormateado() {
        return valor.toPlainString();
    }
}
