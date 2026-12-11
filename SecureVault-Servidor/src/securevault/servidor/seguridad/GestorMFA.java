package securevault.servidor.seguridad;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Gestor de códigos MFA temporales con vigencia de 2 minutos y límite de intentos fallidos.
 */
public class GestorMFA {

    private static final int SEGUNDOS_VIGENCIA = 120;
    private static final int MAX_INTENTOS = 5;
    private final SecureRandom random = new SecureRandom();
    private final Map<String, CodigoMfa> pendientes = new ConcurrentHashMap<>();

    public static final class CodigoMfa {
        public final String codigo;
        public final LocalDateTime creacion;
        public int intentosFallidos;

        public CodigoMfa(String codigo) {
            this.codigo = codigo;
            this.creacion = LocalDateTime.now();
            this.intentosFallidos = 0;
        }

        public boolean estaExpirado() {
            return Duration.between(creacion, LocalDateTime.now()).getSeconds() >= SEGUNDOS_VIGENCIA;
        }
    }

    public String generarCodigo(String clave, boolean mostrarEnConsola) {
        if (pendientes.size() > 100) {
            limpiarExpirados();
        }
        int numero = 100000 + random.nextInt(900000);
        String codigo = String.valueOf(numero);
        pendientes.put(clave, new CodigoMfa(codigo));
        if (mostrarEnConsola) {
            System.out.println("[MFA] Código generado para [" + clave + "]: " + codigo + " (válido 2 min)");
        }
        return codigo;
    }

    public boolean validarCodigo(String clave, String codigoIngresado) {
        if (clave == null || codigoIngresado == null) {
            return false;
        }
        CodigoMfa registro = pendientes.get(clave);
        if (registro == null) {
            return false;
        }
        if (registro.estaExpirado()) {
            pendientes.remove(clave);
            return false;
        }
        if (registro.codigo.equals(codigoIngresado.trim())) {
            pendientes.remove(clave);
            return true;
        }
        registro.intentosFallidos++;
        if (registro.intentosFallidos >= MAX_INTENTOS) {
            pendientes.remove(clave);
        }
        return false;
    }

    private void limpiarExpirados() {
        Iterator<Map.Entry<String, CodigoMfa>> iterador = pendientes.entrySet().iterator();
        while (iterador.hasNext()) {
            if (iterador.next().getValue().estaExpirado()) {
                iterador.remove();
            }
        }
    }
}
