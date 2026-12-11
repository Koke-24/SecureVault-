package securevault.cliente.pruebas;

import java.io.IOException;
import java.security.GeneralSecurityException;
import javafx.application.Application;
import javafx.geometry.Insets;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TextArea;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;
import javafx.stage.Stage;
import securevault.cliente.modelo.RespuestaServidor;
import securevault.cliente.red.ConexionProxy;
import securevault.cliente.seguridad.GestorLlaves;
import securevault.cliente.seguridad.Validador;

public class ClienteMalicioso extends Application {

    private static final int ANCHO_VENTANA = 540;
    private static final int ALTO_VENTANA = 340;
    private static final int FILAS_TEXTAREA = 4;
    private static final int ESPACIADO_PX = 10;
    private static final int PADDING_PX = 16;

    @Override
    public void start(Stage stage) {
        Label lbToken = new Label("Ingresa el token JWT capturado (o modificado):");
        TextArea taToken = new TextArea();
        taToken.setPromptText("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...");
        taToken.setWrapText(true);
        taToken.setPrefRowCount(FILAS_TEXTAREA);

        Button btnAlterarBit = new Button("Alterar 1 carácter en Payload");
        Button btnEnviar = new Button("Enviar Token al Servidor");
        btnEnviar.setDefaultButton(true);

        Label lbRespuesta = new Label("Respuesta del Servidor:");
        TextArea taRespuesta = new TextArea();
        taRespuesta.setEditable(false);
        taRespuesta.setWrapText(true);
        taRespuesta.setPrefRowCount(FILAS_TEXTAREA);

        final ConexionProxy conexionProxy = inicializarConexion(taRespuesta);

        btnAlterarBit.setOnAction(event -> {
            String tokenTexto = taToken.getText() == null ? "" : taToken.getText().trim();
            if (tokenTexto.isEmpty()) {
                taRespuesta.setText("Ingresa un token JWT primero para poder alterarlo.");
                return;
            }
            String[] partes = tokenTexto.split("\\.");
            if (partes.length == 3 && !partes[1].isEmpty()) {
                char[] payloadChars = partes[1].toCharArray();
                int idx = payloadChars.length / 2;
                payloadChars[idx] = (payloadChars[idx] == 'A') ? 'B' : 'A';
                taToken.setText(partes[0] + "." + new String(payloadChars) + "." + partes[2]);
                taRespuesta.setText("Se alteró 1 carácter en el payload del token.");
            } else {
                taRespuesta.setText("El texto no tiene formato JWT de 3 partes (Header.Payload.Signature).");
            }
        });

        btnEnviar.setOnAction(event -> {
            if (conexionProxy == null) {
                taRespuesta.setText("No hay conexión configurada (revise cliente.properties).");
                return;
            }
            String raw = taToken.getText() == null ? "" : taToken.getText().trim();
            if (raw.isEmpty()) {
                taRespuesta.setText("Ingresa un token JWT antes de enviarlo al servidor.");
                return;
            }
            try {
                String token = Validador.validarTokenFormato(raw);
                RespuestaServidor resp = conexionProxy.enviarPeticion("LISTAR_ORDENES", token, "{}");
                taRespuesta.setText("Código: " + resp.getCodigo() + "\nÉxito: " + resp.isExito() + "\nMensaje: " + resp.getMensaje());
            } catch (IllegalArgumentException ex) {
                taRespuesta.setText(ex.getMessage());
            } catch (IOException | GeneralSecurityException ex) {
                taRespuesta.setText("Error de comunicación: " + ex.getMessage());
            }
        });

        HBox hbBotones = new HBox(ESPACIADO_PX, btnAlterarBit, btnEnviar);
        VBox vbRoot = new VBox(ESPACIADO_PX, lbToken, taToken, hbBotones, lbRespuesta, taRespuesta);
        vbRoot.setPadding(new Insets(PADDING_PX));

        stage.setTitle("SecureVault - Prueba 3 (Integridad de Token)");
        stage.setResizable(false);
        stage.setScene(new Scene(vbRoot, ANCHO_VENTANA, ALTO_VENTANA));
        stage.centerOnScreen();
        stage.show();
    }

    private ConexionProxy inicializarConexion(TextArea taRespuesta) {
        try {
            return new ConexionProxy(new GestorLlaves());
        } catch (IOException ex) {
            taRespuesta.setText("Error inicializando cliente.properties: " + ex.getMessage());
            return null;
        }
    }

    public static void main(String[] args) {
        launch(args);
    }
}
