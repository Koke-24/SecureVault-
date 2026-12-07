package securevault.cliente.pruebas;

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

    @Override
    public void start(Stage stage) {
        Label lbl1 = new Label("Ingresa el token JWT capturado (o modificado):");
        TextArea taToken = new TextArea();
        taToken.setPromptText("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...");
        taToken.setWrapText(true);
        taToken.setPrefRowCount(4);

        Button btnAlterarBit = new Button("Alterar 1 carácter en Payload");
        Button btnEnviar = new Button("Enviar Token al Servidor");
        btnEnviar.setDefaultButton(true);

        Label lbl2 = new Label("Respuesta del Servidor:");
        TextArea taRespuesta = new TextArea();
        taRespuesta.setEditable(false);
        taRespuesta.setWrapText(true);
        taRespuesta.setPrefRowCount(4);

        ConexionProxy conexionProxyTmp = null;
        try {
            GestorLlaves gestorLlaves = new GestorLlaves();
            conexionProxyTmp = new ConexionProxy(gestorLlaves);
        } catch (Exception ex) {
            taRespuesta.setText("Error inicializando cliente.properties: " + ex.getMessage());
        }
        final ConexionProxy conexionProxy = conexionProxyTmp;

        btnAlterarBit.setOnAction(e -> {
            String t = taToken.getText() == null ? "" : taToken.getText().trim();
            if (t.isEmpty()) {
                taRespuesta.setText("Ingresa un token JWT primero para poder alterarlo.");
                return;
            }
            String[] partes = t.split("\\.");
            if (partes.length == 3 && !partes[1].isEmpty()) {
                char[] p = partes[1].toCharArray();
                int idx = p.length / 2;
                p[idx] = (p[idx] == 'A') ? 'B' : 'A';
                taToken.setText(partes[0] + "." + new String(p) + "." + partes[2]);
                taRespuesta.setText("Se alteró 1 carácter en el payload del token.");
            } else {
                taRespuesta.setText("El texto no tiene formato JWT de 3 partes (Header.Payload.Signature).");
            }
        });

        btnEnviar.setOnAction(e -> {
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
                taRespuesta.setText("Código: " + resp.codigo + "\nÉxito: " + resp.exito + "\nMensaje: " + resp.mensaje);
            } catch (IllegalArgumentException ex) {
                taRespuesta.setText(ex.getMessage());
            } catch (Exception ex) {
                taRespuesta.setText("Error de comunicación: " + ex.getMessage());
            }
        });

        HBox botones = new HBox(10, btnAlterarBit, btnEnviar);
        VBox root = new VBox(10, lbl1, taToken, botones, lbl2, taRespuesta);
        root.setPadding(new Insets(16));

        stage.setTitle("SecureVault - Prueba 3 (Integridad de Token)");
        stage.setResizable(false);
        stage.setScene(new Scene(root, 540, 340));
        stage.centerOnScreen();
        stage.show();
    }

    public static void main(String[] args) {
        launch(args);
    }
}
