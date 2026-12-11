package securevault.cliente;

import java.io.IOException;
import javafx.application.Application;
import javafx.stage.Stage;
import securevault.cliente.controlador.NavegacionUI;

public class SecureVaultCliente extends Application {

    @Override
    public void start(Stage stage) throws IOException {
        NavegacionUI.mostrarInicioSesion(stage);
    }

    public static void main(String[] args) {
        launch(args);
    }
}
