package securevault.cliente.controlador;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.net.URL;
import java.util.ResourceBundle;
import javafx.event.ActionEvent;
import javafx.fxml.FXML;
import javafx.fxml.FXMLLoader;
import javafx.fxml.Initializable;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextField;
import javafx.scene.layout.VBox;
import javafx.stage.Stage;
import securevault.cliente.modelo.RespuestaServidor;
import securevault.cliente.modelo.SesionActual;
import securevault.cliente.red.ConexionProxy;
import securevault.cliente.seguridad.GestorLlaves;
import securevault.cliente.seguridad.Validador;
import securevault.cliente.vista.TecladoVirtual;

public class FXMLInicioSesionController implements Initializable {

    @FXML private VBox vbCredenciales;
    @FXML private VBox vbCodigo;
    @FXML private TextField tfUsuario;
    @FXML private PasswordField pfPassword;
    @FXML private VBox contenedorTeclado;
    @FXML private Button btnIngresar;
    @FXML private Button btnVerificarMfa;
    @FXML private Label lbMfaInfo;
    @FXML private Label lbEstado;

    private GestorLlaves gestorLlaves;
    private ConexionProxy conexionProxy;
    private SesionActual sesion;
    private String usuarioPendiente;
    private TecladoVirtual teclado;

    @Override
    public void initialize(URL url, ResourceBundle rb) {
        try {
            teclado = new TecladoVirtual();
            contenedorTeclado.getChildren().add(teclado);
            this.gestorLlaves = new GestorLlaves();
            this.conexionProxy = new ConexionProxy(gestorLlaves);
            this.sesion = new SesionActual();
            mostrarVistaCredenciales(true);
        } catch (Exception e) {
            lbEstado.setText("Error cargando cliente.properties: " + e.getMessage());
        }
    }

    @FXML
    private void handleBtnIngresar(ActionEvent event) {
        char[] passChars = pfPassword.getText().toCharArray();
        pfPassword.clear();
        try {
            String usuario = Validador.validarUsuario(tfUsuario.getText());
            Validador.validarPassword(passChars);

            JsonObject payload = new JsonObject();
            payload.addProperty("usuario", usuario);
            payload.addProperty("password", new String(passChars));

            RespuestaServidor resp = conexionProxy.enviarPeticion("LOGIN", null, payload.toString());
            lbEstado.setText(resp.mensaje);
            if (resp.exito) {
                this.usuarioPendiente = usuario;
                lbMfaInfo.setText("Código MFA generado en el servidor para " + usuario + ":");
                mostrarVistaCredenciales(false);
                teclado.limpiar();
            }
        } catch (IllegalArgumentException ex) {
            lbEstado.setText(ex.getMessage());
        } catch (Exception ex) {
            lbEstado.setText("Error de conexión: " + ex.getMessage());
        } finally {
            GestorLlaves.limpiar(passChars);
        }
    }

   @FXML
    private void handleBtnVerificarMfa(ActionEvent event) {
        char[] codigoChars = teclado.obtenerCodigo();
        try {
            if (codigoChars == null) {
                lbEstado.setText("El código MFA debe tener exactamente 6 dígitos.");
                return;
            }
            JsonObject payload = new JsonObject();
            payload.addProperty("usuario", usuarioPendiente);
            payload.addProperty("codigo", new String(codigoChars));

            RespuestaServidor resp = conexionProxy.enviarPeticion("VERIFICAR_MFA", null, payload.toString());
            if (!resp.exito) {
                lbEstado.setText(resp.mensaje);
                return;
            }
            JsonObject data = JsonParser.parseString(resp.payloadJson).getAsJsonObject();
            sesion.token = data.get("token").getAsString();
            System.out.println("[CLIENTE] Token JWT de sesión (para pruebas): " + sesion.token);
            sesion.idUsuario = data.get("idUsuario").getAsInt();
            sesion.usuario = data.get("usuario").getAsString();
            sesion.rol = data.get("rol").getAsString();

            abrirPanelPorRol();
        } catch (Exception ex) {
            lbEstado.setText("Error verificando MFA: " + ex.getMessage());
        } finally {
            GestorLlaves.limpiar(codigoChars);
            teclado.limpiar();
        }
    }

    private void mostrarVistaCredenciales(boolean mostrar) {
        vbCredenciales.setVisible(mostrar);
        vbCredenciales.setManaged(mostrar);
        vbCodigo.setVisible(!mostrar);
        vbCodigo.setManaged(!mostrar);
        btnIngresar.setDefaultButton(mostrar);
        btnVerificarMfa.setDefaultButton(!mostrar);
    }

    private void abrirPanelPorRol() throws Exception {
        Stage stage = (Stage) lbEstado.getScene().getWindow();
        FXMLLoader loader;
        Parent root;
        switch (sesion.rol) {
            case "OPERADOR":
                loader = new FXMLLoader(getClass().getResource("/securevault/cliente/vista/FXMLOperador.fxml"));
                root = loader.load();
                ((FXMLOperadorController) loader.getController()).inicializar(stage, gestorLlaves, conexionProxy, sesion);
                stage.setTitle("SecureVault - Operador (" + sesion.usuario + ")");
                break;
            case "AUTORIZADOR":
                loader = new FXMLLoader(getClass().getResource("/securevault/cliente/vista/FXMLAutorizador.fxml"));
                root = loader.load();
                ((FXMLAutorizadorController) loader.getController()).inicializar(stage, gestorLlaves, conexionProxy, sesion);
                stage.setTitle("SecureVault - Autorizador (" + sesion.usuario + ")");
                break;
            case "AUDITOR":
                loader = new FXMLLoader(getClass().getResource("/securevault/cliente/vista/FXMLAuditor.fxml"));
                root = loader.load();
                ((FXMLAuditorController) loader.getController()).inicializar(stage, gestorLlaves, conexionProxy, sesion);
                stage.setTitle("SecureVault - Auditor (" + sesion.usuario + ")");
                break;
            default:
                lbEstado.setText("Rol desconocido: " + sesion.rol);
                return;
        }
        stage.setResizable(false);
        stage.setScene(new Scene(root));
        stage.sizeToScene();
        stage.centerOnScreen();
        stage.show();
    }
}
