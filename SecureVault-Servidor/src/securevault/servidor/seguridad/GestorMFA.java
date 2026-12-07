package securevault.servidor.seguridad;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Gestor de códigos MFA temporales (vigencia 2 minutos).
 */
public class GestorMFA {

    private static final int MINUTOS_VIGENCIA = 2;
    private final SecureRandom random = new SecureRandom();
    private final Map<String, CodigoMfa> pendientes = new ConcurrentHashMap<>();

    public static final class CodigoMfa {
        public final String codigo;
        public final LocalDateTime creacion;

        public CodigoMfa(String codigo) {
            this.codigo = codigo;
            this.creacion = LocalDateTime.now();
        }

        public boolean estaExpirado() {
            return Duration.between(creacion, LocalDateTime.now()).toMinutes() >= MINUTOS_VIGENCIA;
        }
    }

    public String generarCodigo(String clave) {
        int num = 100000 + random.nextInt(900000);
        String codigo = String.valueOf(num);
        pendientes.put(clave, new CodigoMfa(codigo));
        System.out.println("[MFA] Código generado para [" + clave + "]: " + codigo + " (válido " + MINUTOS_VIGENCIA + " min)");
        return codigo;
    }

    public boolean validarCodigo(String clave, String codigoIngresado) {
        if (clave == null || codigoIngresado == null) {
            return false;
        }
        CodigoMfa data = pendientes.get(clave);
        if (data == null) {
            return false;
        }
        if (data.estaExpirado()) {
            pendientes.remove(clave);
            return false;
        }
        if (data.codigo.equals(codigoIngresado.trim())) {
            pendientes.remove(clave);
            return true;
        }
        return false;
    }
}
