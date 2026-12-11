package securevault.cliente.controlador;

import javafx.scene.control.Alert;
import javafx.scene.control.Label;
import javafx.stage.Window;

public final class AlertasUI {

    private static final double ANCHO_CONTENIDO_PX = 420.0;

    private AlertasUI() {}

    public static void mostrarInfo(Window owner, String titulo, String mensaje) {
        mostrar(owner, Alert.AlertType.INFORMATION, titulo, mensaje);
    }

    public static void mostrarAdvertencia(Window owner, String titulo, String mensaje) {
        mostrar(owner, Alert.AlertType.WARNING, titulo, mensaje);
    }

    public static void mostrarError(Window owner, String titulo, String mensaje) {
        mostrar(owner, Alert.AlertType.ERROR, titulo, mensaje);
    }

    private static void mostrar(Window owner, Alert.AlertType tipo, String titulo, String mensaje) {
        Alert alerta = new Alert(tipo);
        if (owner != null) {
            alerta.initOwner(owner);
        }
        alerta.setTitle(titulo);
        alerta.setHeaderText(null);

        Label lbContenido = new Label(mensaje != null ? mensaje : "");
        lbContenido.setWrapText(true);
        lbContenido.setPrefWidth(ANCHO_CONTENIDO_PX);
        alerta.getDialogPane().setContent(lbContenido);
        alerta.showAndWait();
    }
}
