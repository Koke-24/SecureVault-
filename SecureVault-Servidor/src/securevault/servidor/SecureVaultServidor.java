package securevault.servidor;

import securevault.servidor.core.ServidorMain;
import securevault.servidor.proxy.ProxyMain;

/**
 * Raíz de composición de SecureVault-Servidor.
 * Inicia el Servidor Central (Core) y el Proxy / Firewall de Aplicación en un mismo arranque.
 */
public class SecureVaultServidor {

    public static void main(String[] args) {
        System.out.println("====================================================");
        System.out.println("  SecureVault-Servidor | Iniciando Core + Proxy");
        System.out.println("====================================================");

        Thread hiloServidor = new Thread(() -> {
            try {
                new ServidorMain().iniciar();
            } catch (Exception e) {
                System.err.println("[CORE] Error fatal en ServidorMain: " + e.getMessage());
                e.printStackTrace();
            }
        }, "SecureVault-Core");

        hiloServidor.start();

        try {
            // Pequeña espera para asegurar que el puerto interno del Core esté escuchando antes del Proxy
            Thread.sleep(400);
            new ProxyMain().iniciar();
        } catch (Exception e) {
            System.err.println("[PROXY] Error fatal en ProxyMain: " + e.getMessage());
            e.printStackTrace();
        }
    }
}
