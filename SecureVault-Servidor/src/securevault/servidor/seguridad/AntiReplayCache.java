package securevault.servidor.seguridad;

import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Caché temporal en memoria para prevenir ataques de repetición (Replay Attack)
 * validando ventana de tiempo y unicidad de nonce.
 */
public final class AntiReplayCache {

    private final long ventanaMs;
    private final Map<String, Long> noncesUsados = new ConcurrentHashMap<>();

    public AntiReplayCache(long ventanaMs) {
        this.ventanaMs = ventanaMs;
    }

    public boolean validarYRegistrar(long timestamp, String nonce) {
        if (nonce == null || nonce.trim().isEmpty() || nonce.length() > 64) {
            return false;
        }
        long tiempoActual = System.currentTimeMillis();
        if (Math.abs(tiempoActual - timestamp) > ventanaMs) {
            return false;
        }
        if (noncesUsados.size() > 1000) {
            limpiarExpirados(tiempoActual);
        }
        return noncesUsados.putIfAbsent(nonce.trim(), timestamp) == null;
    }

    private void limpiarExpirados(long tiempoActual) {
        Iterator<Map.Entry<String, Long>> iterador = noncesUsados.entrySet().iterator();
        while (iterador.hasNext()) {
            Map.Entry<String, Long> entrada = iterador.next();
            if (tiempoActual - entrada.getValue() > ventanaMs) {
                iterador.remove();
            }
        }
    }
}
