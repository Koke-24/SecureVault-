package securevault.cliente.controlador;

import com.google.gson.Gson;
import com.google.gson.JsonParseException;
import com.google.gson.reflect.TypeToken;
import java.io.File;
import java.io.IOException;
import java.net.URL;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.ResourceBundle;
import javafx.collections.FXCollections;
import javafx.event.ActionEvent;
import javafx.fxml.FXML;
import javafx.fxml.Initializable;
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

    private static final int MAX_DOCUMENTOS = 5;
    private static final int MAX_TAMANO_DOCUMENTO_BYTES = 2 * 1024 * 1024;
    private static final int BYTES_POR_KB = 1024;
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
        lbHeader.setText("OPERADOR: " + sesion.getUsuario() + " | Emisión de Órdenes Críticas");
        cargarOrdenes();
    }

    @FXML
    private void handleBtnAdjuntar(ActionEvent event) {
        if (documentosAdjuntos.size() >= MAX_DOCUMENTOS) {
            AlertasUI.mostrarAdvertencia(stage, "Límite de documentos",
                    "Máximo " + MAX_DOCUMENTOS + " documentos permitidos por orden.");
            return;
        }
        FileChooser fc = new FileChooser();
        fc.setTitle("Seleccionar documento de respaldo");
        fc.getExtensionFilters().add(
                new FileChooser.ExtensionFilter("Documentos permitidos (PDF, JPG, PNG)", "*.pdf", "*.jpg", "*.jpeg", "*.png"));
        File file = fc.showOpenDialog(stage);
        if (file != null) {
            try {
                DocumentoDTO doc = GestorArchivosLocal.leerDocumentoBase64(file, MAX_TAMANO_DOCUMENTO_BYTES);
                int tamanoKb = Base64.getDecoder().decode(doc.getContenidoBase64()).length / BYTES_POR_KB;
                documentosAdjuntos.add(doc);
                lvDocs.getItems().add(file.getName() + " (" + tamanoKb + " KB)");
                lbEstado.setText("Documento agregado (" + documentosAdjuntos.size() + "/" + MAX_DOCUMENTOS + ").");
            } catch (IllegalArgumentException ex) {
                AlertasUI.mostrarAdvertencia(stage, "Documento inválido", ex.getMessage());
            } catch (IOException ex) {
                AlertasUI.mostrarError(stage, "Error de lectura", "Error leyendo archivo: " + ex.getMessage());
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
            if (documentosAdjuntos.isEmpty() || documentosAdjuntos.size() > MAX_DOCUMENTOS) {
                AlertasUI.mostrarAdvertencia(stage, "Documentos requeridos",
                        "Debe adjuntar entre 1 y " + MAX_DOCUMENTOS + " documentos de respaldo.");
                return;
            }
            OrdenDTO orden = new OrdenDTO();
            orden.setIdSolicitante(sesion.getIdUsuario());
            orden.setMonto(Validador.validarMonto(tfMonto.getText()));
            orden.setBeneficiario(Validador.validarTexto(tfBeneficiario.getText(), "Beneficiario", 2, 120));
            orden.setDescripcion(Validador.validarTexto(taDescripcion.getText(), "Descripción", 4, 400));
            orden.setDocumentos(new ArrayList<>(documentosAdjuntos));

            // Se firma el proceso (datos de la orden), no los documentos
            orden.setFirmaSolicitante(gestorLlaves.firmarConLlaveUsuario(
                    sesion.getUsuario(), orden.obtenerCadenaFirmaSolicitante()));

            RespuestaServidor resp = conexionProxy.enviarPeticion("CREAR_ORDEN", sesion.getToken(), GSON.toJson(orden));
            if (resp.isExito()) {
                lbEstado.setText("");
                AlertasUI.mostrarInfo(stage, "Orden registrada", resp.getMensaje());
                tfMonto.clear();
                tfBeneficiario.clear();
                taDescripcion.clear();
                documentosAdjuntos.clear();
                lvDocs.getItems().clear();
                cargarOrdenes();
            } else {
                AlertasUI.mostrarError(stage, "Orden rechazada", resp.getMensaje());
            }
        } catch (IllegalArgumentException ex) {
            AlertasUI.mostrarAdvertencia(stage, "Validación de orden", ex.getMessage());
        } catch (IOException | GeneralSecurityException ex) {
            AlertasUI.mostrarError(stage, "Error enviando orden", "Error enviando orden: " + ex.getMessage());
        }
    }

    @FXML
    private void handleBtnRefrescar(ActionEvent event) {
        cargarOrdenes();
    }

    @FXML
    private void handleBtnLogout(ActionEvent event) {
        NavegacionUI.cerrarSesion(stage, conexionProxy, sesion, lbEstado);
    }

    private void configurarTabla() {
        TableColumn<OrdenDTO, Number> cId = new TableColumn<>("ID");
        cId.setCellValueFactory(d -> new javafx.beans.property.SimpleIntegerProperty(d.getValue().getIdOrden()));

        TableColumn<OrdenDTO, String> cMonto = new TableColumn<>("Monto");
        cMonto.setCellValueFactory(d -> new javafx.beans.property.SimpleStringProperty(d.getValue().getMonto()));

        TableColumn<OrdenDTO, String> cBenef = new TableColumn<>("Beneficiario");
        cBenef.setCellValueFactory(d -> new javafx.beans.property.SimpleStringProperty(d.getValue().getBeneficiario()));

        TableColumn<OrdenDTO, String> cEstado = new TableColumn<>("Estado");
        cEstado.setCellValueFactory(d -> new javafx.beans.property.SimpleStringProperty(d.getValue().getEstado()));

        TableColumn<OrdenDTO, String> cFecha = new TableColumn<>("Fecha");
        cFecha.setCellValueFactory(d -> new javafx.beans.property.SimpleStringProperty(d.getValue().getFechaCreacion()));

        tvOrdenes.getColumns().addAll(cId, cMonto, cBenef, cEstado, cFecha);
        tvOrdenes.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY);
    }

    private void cargarOrdenes() {
        try {
            RespuestaServidor resp = conexionProxy.enviarPeticion("LISTAR_ORDENES", sesion.getToken(), "{}");
            if (resp.isExito()) {
                List<OrdenDTO> lista = GSON.fromJson(resp.getPayloadJson(), new TypeToken<List<OrdenDTO>>(){}.getType());
                tvOrdenes.setItems(FXCollections.observableArrayList(lista));
            } else {
                AlertasUI.mostrarAdvertencia(stage, "Consulta de órdenes", resp.getMensaje());
            }
        } catch (IOException | GeneralSecurityException | JsonParseException ex) {
            AlertasUI.mostrarError(stage, "Error de consulta", "Error cargando órdenes: " + ex.getMessage());
        }
    }
}
