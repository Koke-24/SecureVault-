package securevault.cliente.controlador;

import java.io.IOException;
import java.security.GeneralSecurityException;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Label;
import javafx.stage.Stage;
import securevault.cliente.modelo.SesionActual;
import securevault.cliente.red.ConexionProxy;

/**
 * Utilidad compartida de navegación para los controladores JavaFX del cliente.
 */
public final class NavegacionUI {

    private NavegacionUI() {}

    public static void cerrarSesion(Stage stage, ConexionProxy conexionProxy, SesionActual sesion, Label etiquetaEstado) {
        if (conexionProxy != null && sesion != null && sesion.token != null) {
            try {
                conexionProxy.enviarPeticion("LOGOUT", sesion.token, "{}");
            } catch (IOException | GeneralSecurityException ex) {
                System.err.println("[CLIENTE] No se pudo notificar cierre de sesión al servidor: " + ex.getMessage());
            }
        }
        if (sesion != null) {
            sesion.limpiar();
        }
        try {
            Parent root = FXMLLoader.load(NavegacionUI.class.getResource("/securevault/cliente/vista/FXMLInicioSesion.fxml"));
            stage.setTitle("SecureVault - Autenticación");
            stage.setScene(new Scene(root));
            stage.sizeToScene();
            stage.centerOnScreen();
        } catch (IOException ex) {
            if (etiquetaEstado != null) {
                etiquetaEstado.setText("Error regresando a login: " + ex.getMessage());
            }
        }
    }
}
