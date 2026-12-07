package securevault.servidor.seguridad;

import java.util.Arrays;

/**
 * Utilidad para patrón Read-Once Objects (limpieza inmediata de arreglos sensibles en memoria).
 */
public class ReadOnceUtil {

    public static void limpiar(char[] datos) {
        if (datos != null) {
            Arrays.fill(datos, '\0');
        }
    }

    public static void limpiar(byte[] datos) {
        if (datos != null) {
            Arrays.fill(datos, (byte) 0);
        }
    }
}
