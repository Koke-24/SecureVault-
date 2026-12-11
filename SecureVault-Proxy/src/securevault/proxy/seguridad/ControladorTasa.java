package securevault.proxy.seguridad;

import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

public class ControladorTasa {

    private static final int UMBRAL_LIMPIEZA_IPS = 200;
    private static final long VENTANA_EXPIRACION_SEGUNDOS = 60L;

    private final int maxPeticionesPorSegundo;
    private final Map<String, VentanaTasa> controlTasas = new ConcurrentHashMap<>();

    private static final class VentanaTasa {
        private long segundoActual;
        private final AtomicInteger contador = new AtomicInteger(0);
    }

    public ControladorTasa(int maxPeticionesPorSegundo) {
        this.maxPeticionesPorSegundo = maxPeticionesPorSegundo;
    }

    public boolean permitir(String ipCliente) {
        long segundo = System.currentTimeMillis() / 1000L;
        if (controlTasas.size() > UMBRAL_LIMPIEZA_IPS) {
            limpiarExpiradas(segundo);
        }
        VentanaTasa ventana = controlTasas.computeIfAbsent(ipCliente, k -> new VentanaTasa());
        synchronized (ventana) {
            if (ventana.segundoActual != segundo) {
                ventana.segundoActual = segundo;
                ventana.contador.set(0);
            }
            return ventana.contador.incrementAndGet() <= maxPeticionesPorSegundo;
        }
    }

    private void limpiarExpiradas(long segundoActual) {
        Iterator<Map.Entry<String, VentanaTasa>> iterador = controlTasas.entrySet().iterator();
        while (iterador.hasNext()) {
            VentanaTasa ventana = iterador.next().getValue();
            if (segundoActual - ventana.segundoActual > VENTANA_EXPIRACION_SEGUNDOS) {
                iterador.remove();
            }
        }
    }
}
