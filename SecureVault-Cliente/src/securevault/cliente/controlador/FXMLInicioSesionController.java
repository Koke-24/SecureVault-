package securevault.cliente.controlador;

import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;
import java.io.IOException;
import java.net.URL;
import java.security.GeneralSecurityException;
import java.util.ResourceBundle;
import javafx.event.ActionEvent;
import javafx.fxml.FXML;
import javafx.fxml.Initializable;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextField;
import javafx.scene.layout.VBox;
import javafx.stage.Stage;
import javafx.stage.Window;
import securevault.cliente.modelo.RespuestaServidor;
import securevault.cliente.modelo.SesionActual;
import securevault.cliente.red.ConexionProxy;
import securevault.cliente.seguridad.GestorLlaves;
import securevault.cliente.seguridad.Validador;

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
        } catch (IOException ex) {
            AlertasUI.mostrarError(obtenerVentana(), "Error de configuración",
                    "Error cargando cliente.properties: " + ex.getMessage());
        }
    }

    private Window obtenerVentana() {
        return lbEstado.getScene() != null ? lbEstado.getScene().getWindow() : null;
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
            if (resp.isExito()) {
                lbEstado.setText("");
                this.usuarioPendiente = usuario;
                lbMfaInfo.setText("Código MFA generado en el servidor para " + usuario + ":");
                mostrarVistaCredenciales(false);
                teclado.limpiar();
            } else {
                AlertasUI.mostrarAdvertencia(obtenerVentana(), "Acceso denegado", resp.getMensaje());
            }
        } catch (IllegalArgumentException ex) {
            AlertasUI.mostrarAdvertencia(obtenerVentana(), "Datos inválidos", ex.getMessage());
        } catch (IOException | GeneralSecurityException ex) {
            AlertasUI.mostrarError(obtenerVentana(), "Error de conexión",
                    "Error de conexión: " + ex.getMessage());
        } finally {
            GestorLlaves.limpiar(passChars);
        }
    }

   @FXML
    private void handleBtnVerificarMfa(ActionEvent event) {
        char[] codigoChars = teclado.obtenerCodigo();
        try {
            String codigo = Validador.validarCodigoMfa(codigoChars);
            JsonObject payload = new JsonObject();
            payload.addProperty("usuario", usuarioPendiente);
            payload.addProperty("codigo", codigo);

            RespuestaServidor resp = conexionProxy.enviarPeticion("VERIFICAR_MFA", null, payload.toString());
            if (!resp.isExito()) {
                AlertasUI.mostrarAdvertencia(obtenerVentana(), "Verificación fallida", resp.getMensaje());
                return;
            }
            JsonObject data = JsonParser.parseString(resp.getPayloadJson()).getAsJsonObject();
            sesion.setToken(data.get("token").getAsString());
            if (Boolean.getBoolean("securevault.debug")) {
                System.out.println("[CLIENTE] Token JWT de sesión (debug): " + sesion.getToken());
            }
            sesion.setIdUsuario(data.get("idUsuario").getAsInt());
            sesion.setUsuario(data.get("usuario").getAsString());
            sesion.setRol(data.get("rol").getAsString());

            Stage stage = (Stage) lbEstado.getScene().getWindow();
            if (!NavegacionUI.abrirPanelPorRol(stage, gestorLlaves, conexionProxy, sesion)) {
                AlertasUI.mostrarError(stage, "Error de acceso", "Rol desconocido: " + sesion.getRol());
            }
        } catch (IllegalArgumentException ex) {
            AlertasUI.mostrarAdvertencia(obtenerVentana(), "Código inválido", ex.getMessage());
        } catch (IOException | GeneralSecurityException | JsonParseException ex) {
            AlertasUI.mostrarError(obtenerVentana(), "Error de verificación",
                    "Error verificando MFA: " + ex.getMessage());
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
}
