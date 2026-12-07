package securevault.cliente.controlador;

import com.google.gson.Gson;
import com.google.gson.reflect.TypeToken;
import java.io.File;
import java.net.URL;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.ResourceBundle;
import javafx.collections.FXCollections;
import javafx.event.ActionEvent;
import javafx.fxml.FXML;
import javafx.fxml.FXMLLoader;
import javafx.fxml.Initializable;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Label;
import javafx.scene.control.ListView;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.stage.FileChooser;
import javafx.stage.Stage;
import securevault.cliente.modelo.DocumentoDTO;
import securevault.cliente.modelo.OrdenDTO;
import securevault.cliente.modelo.RespuestaServidor;
import securevault.cliente.modelo.SesionActual;
import securevault.cliente.red.ConexionProxy;
import securevault.cliente.seguridad.GestorLlaves;
import securevault.cliente.seguridad.Validador;

/**
 * Controlador FXML para el rol OPERADOR / SOLICITANTE.
 */
public class FXMLOperadorController implements Initializable {

    private static final Gson GSON = new Gson();

    @FXML private Label lbHeader;
    @FXML private TextField tfMonto;
    @FXML private TextField tfBeneficiario;
    @FXML private TextArea taDescripcion;
    @FXML private ListView<String> lvDocs;
    @FXML private Label lbEstado;
    @FXML private TableView<OrdenDTO> tvOrdenes;

    private Stage stage;
    private GestorLlaves gestorLlaves;
    private ConexionProxy conexionProxy;
    private SesionActual sesion;
    private final List<DocumentoDTO> documentosAdjuntos = new ArrayList<>();

    @Override
    public void initialize(URL url, ResourceBundle rb) {
        configurarTabla();
    }

    public void inicializar(Stage stage, GestorLlaves gestorLlaves, ConexionProxy conexionProxy, SesionActual sesion) {
        this.stage = stage;
        this.gestorLlaves = gestorLlaves;
        this.conexionProxy = conexionProxy;
        this.sesion = sesion;
        lbHeader.setText("OPERADOR: " + sesion.usuario + " | Emisión de Órdenes Críticas");
        cargarOrdenes();
    }

    @FXML
    private void handleBtnAdjuntar(ActionEvent event) {
        if (documentosAdjuntos.size() >= 5) {
            lbEstado.setText("Máximo 5 documentos permitidos por orden.");
            return;
        }
        FileChooser fc = new FileChooser();
        fc.setTitle("Seleccionar documento de respaldo");
        fc.getExtensionFilters().add(
                new FileChooser.ExtensionFilter("Documentos permitidos (PDF, JPG, PNG)", "*.pdf", "*.jpg", "*.jpeg", "*.png"));
        File file = fc.showOpenDialog(stage);
        if (file != null) {
            try {
                byte[] bytes = Files.readAllBytes(file.toPath());
                if (bytes.length == 0 || bytes.length > 2 * 1024 * 1024) {
                    lbEstado.setText("El archivo debe pesar entre 1 byte y 2 MB.");
                    return;
                }
                DocumentoDTO doc = new DocumentoDTO();
                doc.nombreArchivo = file.getName();
                doc.contenidoBase64 = Base64.getEncoder().encodeToString(bytes);
                documentosAdjuntos.add(doc);
                lvDocs.getItems().add(file.getName() + " (" + (bytes.length / 1024) + " KB)");
                lbEstado.setText("Documento agregado (" + documentosAdjuntos.size() + "/5).");
            } catch (Exception ex) {
                lbEstado.setText("Error leyendo archivo: " + ex.getMessage());
            }
        }
    }

    @FXML
    private void handleBtnLimpiarDocs(ActionEvent event) {
        documentosAdjuntos.clear();
        lvDocs.getItems().clear();
    }

    @FXML
    private void handleBtnEnviar(ActionEvent event) {
        try {
            if (documentosAdjuntos.isEmpty() || documentosAdjuntos.size() > 5) {
                lbEstado.setText("Debe adjuntar entre 1 y 5 documentos de respaldo.");
                return;
            }
            OrdenDTO orden = new OrdenDTO();
            orden.idSolicitante = sesion.idUsuario;
            orden.monto = Validador.validarMonto(tfMonto.getText());
            orden.beneficiario = Validador.validarTexto(tfBeneficiario.getText(), "Beneficiario", 2, 120);
            orden.descripcion = Validador.validarTexto(taDescripcion.getText(), "Descripción", 4, 400);
            orden.documentos = new ArrayList<>(documentosAdjuntos);

            // Se firma el proceso (datos de la orden), no los documentos
            orden.firmaSolicitante = gestorLlaves.firmarConLlaveUsuario(
                    sesion.usuario, orden.obtenerCadenaFirmaSolicitante());

            RespuestaServidor resp = conexionProxy.enviarPeticion("CREAR_ORDEN", sesion.token, GSON.toJson(orden));
            lbEstado.setText(resp.mensaje);
            if (resp.exito) {
                tfMonto.clear();
                tfBeneficiario.clear();
                taDescripcion.clear();
                documentosAdjuntos.clear();
                lvDocs.getItems().clear();
                cargarOrdenes();
            }
        } catch (IllegalArgumentException ex) {
            lbEstado.setText(ex.getMessage());
        } catch (Exception ex) {
            lbEstado.setText("Error enviando orden: " + ex.getMessage());
        }
    }

    @FXML
    private void handleBtnRefrescar(ActionEvent event) {
        cargarOrdenes();
    }

    @FXML
    private void handleBtnLogout(ActionEvent event) {
        try {
            conexionProxy.enviarPeticion("LOGOUT", sesion.token, "{}");
        } catch (Exception ignored) {}
        sesion.limpiar();
        try {
            Parent root = FXMLLoader.load(getClass().getResource("/securevault/cliente/vista/FXMLInicioSesion.fxml"));
            stage.setTitle("SecureVault - Autenticación");
            stage.setScene(new Scene(root));
            stage.sizeToScene();
            stage.centerOnScreen();
        } catch (Exception ex) {
            lbEstado.setText("Error regresando a login: " + ex.getMessage());
        }
    }

    private void configurarTabla() {
        TableColumn<OrdenDTO, Number> cId = new TableColumn<>("ID");
        cId.setCellValueFactory(d -> new javafx.beans.property.SimpleIntegerProperty(d.getValue().idOrden));

        TableColumn<OrdenDTO, String> cMonto = new TableColumn<>("Monto");
        cMonto.setCellValueFactory(d -> new javafx.beans.property.SimpleStringProperty(d.getValue().monto));

        TableColumn<OrdenDTO, String> cBenef = new TableColumn<>("Beneficiario");
        cBenef.setCellValueFactory(d -> new javafx.beans.property.SimpleStringProperty(d.getValue().beneficiario));

        TableColumn<OrdenDTO, String> cEstado = new TableColumn<>("Estado");
        cEstado.setCellValueFactory(d -> new javafx.beans.property.SimpleStringProperty(d.getValue().estado));

        TableColumn<OrdenDTO, String> cFecha = new TableColumn<>("Fecha");
        cFecha.setCellValueFactory(d -> new javafx.beans.property.SimpleStringProperty(d.getValue().fechaCreacion));

        tvOrdenes.getColumns().addAll(cId, cMonto, cBenef, cEstado, cFecha);
        tvOrdenes.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY);
    }

    private void cargarOrdenes() {
        try {
            RespuestaServidor resp = conexionProxy.enviarPeticion("LISTAR_ORDENES", sesion.token, "{}");
            if (resp.exito) {
                List<OrdenDTO> lista = GSON.fromJson(resp.payloadJson, new TypeToken<List<OrdenDTO>>(){}.getType());
                tvOrdenes.setItems(FXCollections.observableArrayList(lista));
            } else {
                lbEstado.setText(resp.mensaje);
            }
        } catch (Exception ex) {
            lbEstado.setText("Error cargando órdenes: " + ex.getMessage());
        }
    }
}
