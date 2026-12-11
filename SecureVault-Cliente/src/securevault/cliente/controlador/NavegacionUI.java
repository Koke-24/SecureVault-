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
import securevault.cliente.seguridad.GestorLlaves;

public final class NavegacionUI {

    private static final String RUTA_VISTAS = "/securevault/cliente/vista/";

    private NavegacionUI() {}

    public static boolean abrirPanelPorRol(
            Stage stage, GestorLlaves gestorLlaves, ConexionProxy conexionProxy, SesionActual sesion)
            throws IOException {
        FXMLLoader loader;
        Parent root;
        String titulo;
        switch (sesion.getRol()) {
            case "OPERADOR":
                loader = new FXMLLoader(NavegacionUI.class.getResource(RUTA_VISTAS + "FXMLOperador.fxml"));
                root = loader.load();
                ((FXMLOperadorController) loader.getController()).inicializar(stage, gestorLlaves, conexionProxy, sesion);
                titulo = "SecureVault - Operador (" + sesion.getUsuario() + ")";
                break;
            case "AUTORIZADOR":
                loader = new FXMLLoader(NavegacionUI.class.getResource(RUTA_VISTAS + "FXMLAutorizador.fxml"));
                root = loader.load();
                ((FXMLAutorizadorController) loader.getController()).inicializar(stage, gestorLlaves, conexionProxy, sesion);
                titulo = "SecureVault - Autorizador (" + sesion.getUsuario() + ")";
                break;
            case "AUDITOR":
                loader = new FXMLLoader(NavegacionUI.class.getResource(RUTA_VISTAS + "FXMLAuditor.fxml"));
                root = loader.load();
                ((FXMLAuditorController) loader.getController()).inicializar(stage, gestorLlaves, conexionProxy, sesion);
                titulo = "SecureVault - Auditor (" + sesion.getUsuario() + ")";
                break;
            default:
                return false;
        }
        mostrarEscena(stage, root, titulo);
        return true;
    }

    public static void mostrarInicioSesion(Stage stage) throws IOException {
        Parent root = FXMLLoader.load(NavegacionUI.class.getResource(RUTA_VISTAS + "FXMLInicioSesion.fxml"));
        mostrarEscena(stage, root, "SecureVault - Autenticación");
    }

    public static void cerrarSesion(Stage stage, ConexionProxy conexionProxy, SesionActual sesion, Label etiquetaEstado) {
        if (conexionProxy != null && sesion != null && sesion.getToken() != null) {
            try {
                conexionProxy.enviarPeticion("LOGOUT", sesion.getToken(), "{}");
            } catch (IOException | GeneralSecurityException ex) {
                System.err.println("[CLIENTE] No se pudo notificar cierre de sesión al servidor: " + ex.getMessage());
            }
        }
        if (sesion != null) {
            sesion.limpiar();
        }
        try {
            mostrarInicioSesion(stage);
        } catch (IOException ex) {
            if (etiquetaEstado != null) {
                etiquetaEstado.setText("Error regresando a login: " + ex.getMessage());
            }
        }
    }

    private static void mostrarEscena(Stage stage, Parent root, String titulo) {
        stage.setTitle(titulo);
        stage.setResizable(false);
        stage.setScene(new Scene(root));
        stage.sizeToScene();
        stage.centerOnScreen();
        stage.show();
    }
}
