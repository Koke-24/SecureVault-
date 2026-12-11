package securevault.cliente.controlador;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.reflect.TypeToken;
import java.io.IOException;
import java.net.URL;
import java.security.GeneralSecurityException;
import java.util.List;
import java.util.ResourceBundle;
import javafx.collections.FXCollections;
import javafx.event.ActionEvent;
import javafx.fxml.FXML;
import javafx.fxml.Initializable;
import javafx.scene.control.Label;
import javafx.scene.control.ListView;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.text.Text;
import javafx.stage.Stage;
import securevault.cliente.modelo.DocumentoDTO;
import securevault.cliente.modelo.OrdenDTO;
import securevault.cliente.modelo.RespuestaServidor;
import securevault.cliente.modelo.SesionActual;
import securevault.cliente.red.ConexionProxy;
import securevault.cliente.seguridad.GestorLlaves;
import securevault.cliente.seguridad.Validador;

/**
 * Controlador FXML para el rol AUTORIZADOR / SUPERVISOR.
 */
public class FXMLAutorizadorController implements Initializable {

    private static final int HTTP_FORBIDDEN = 403;
    private static final Gson GSON = new Gson();

    @FXML private Label lbHeader;
    @FXML private TableView<OrdenDTO> tvOrdenes;
    @FXML private TableView<DetalleCampo> tvDetalle;
    @FXML private ListView<String> lvDocs;
    @FXML private Label lbEstado;

    public static final class DetalleCampo {
        private final String campo;
        private final String valor;

        public DetalleCampo(String campo, String valor) {
            this.campo = campo;
            this.valor = valor;
        }

        public String getCampo() {
            return campo;
        }

        public String getValor() {
            return valor;
        }
    }

    private Stage stage;
    private GestorLlaves gestorLlaves;
    private ConexionProxy conexionProxy;
    private SesionActual sesion;
    private List<DocumentoDTO> docsActuales;

    @Override
    public void initialize(URL url, ResourceBundle rb) {
        configurarTabla();
        configurarTablaDetalle();
        tvOrdenes.getSelectionModel().selectedItemProperty().addListener((obs, oldSel, sel) -> {
            if (sel == null) {
                tvDetalle.getItems().clear();
                return;
            }
            tvDetalle.setItems(FXCollections.observableArrayList(
                    new DetalleCampo("ID Orden", String.valueOf(sel.getIdOrden())),
                    new DetalleCampo("Estado", sel.getEstado()),
                    new DetalleCampo("Solicitante", sel.getNombreSolicitante()),
                    new DetalleCampo("Monto", "$" + sel.getMonto()),
                    new DetalleCampo("Beneficiario", sel.getBeneficiario()),
                    new DetalleCampo("Descripción", sel.getDescripcion()),
                    new DetalleCampo("Fecha Creación", sel.getFechaCreacion()),
                    new DetalleCampo("Autorizador", sel.getNombreAutorizador() != null ? sel.getNombreAutorizador() : "-"),
                    new DetalleCampo("Fecha Resolución", sel.getFechaResolucion() != null ? sel.getFechaResolucion() : "-"),
                    new DetalleCampo("Firma Solicitante", sel.getFirmaSolicitante())
            ));
            cargarDocumentos(sel.getIdOrden());
        });
    }

    public void inicializar(Stage stage, GestorLlaves gestorLlaves, ConexionProxy conexionProxy, SesionActual sesion) {
        this.stage = stage;
        this.gestorLlaves = gestorLlaves;
        this.conexionProxy = conexionProxy;
        this.sesion = sesion;
        lbHeader.setText("AUTORIZADOR: " + sesion.getUsuario() + " | Evaluación y No Repudio");
        cargarOrdenes();
    }

    @FXML
    private void handleBtnAbrirDoc(ActionEvent event) {
        int idx = lvDocs.getSelectionModel().getSelectedIndex();
        if (idx < 0 || docsActuales == null || idx >= docsActuales.size()) {
            AlertasUI.mostrarAdvertencia(stage, "Documento requerido", "Seleccione un documento de la lista.");
            return;
        }
        DocumentoDTO doc = docsActuales.get(idx);
        try {
            String rutaGuardada = GestorArchivosLocal.abrirDocumentoTemporal(doc);
            if (rutaGuardada != null) {
                AlertasUI.mostrarInfo(stage, "Documento guardado", "Documento guardado en: " + rutaGuardada);
            }
        } catch (IOException | IllegalArgumentException ex) {
            AlertasUI.mostrarError(stage, "Error al abrir documento", "No se pudo abrir el documento: " + ex.getMessage());
        }
    }

    @FXML
    private void handleBtnAprobar(ActionEvent event) {
        resolverOrden("APROBADA", "Aprobar");
    }

    @FXML
    private void handleBtnRechazar(ActionEvent event) {
        resolverOrden("RECHAZADA", "Rechazar");
    }

    private void resolverOrden(String decision, String accionTexto) {
        OrdenDTO seleccion = tvOrdenes.getSelectionModel().getSelectedItem();
        if (seleccion == null) {
            AlertasUI.mostrarAdvertencia(stage, "Selección requerida", "Seleccione una orden.");
            return;
        }
        if (!"PENDIENTE".equals(seleccion.getEstado())) {
            AlertasUI.mostrarAdvertencia(stage, "Orden ya resuelta",
                    "La orden #" + seleccion.getIdOrden() + " ya fue resuelta (" + seleccion.getEstado() + ").");
            return;
        }
        try {
            char[] codigoMfaChars = solicitarCodigo(seleccion, accionTexto);
            if (codigoMfaChars == null) {
                return;
            }
            try {
                String codigoMfa = Validador.validarCodigoMfa(codigoMfaChars);
                String firmaAutorizador = gestorLlaves.firmarConLlaveUsuario(
                        sesion.getUsuario(), seleccion.obtenerCadenaFirmaAutorizador(decision));

                JsonObject payload = new JsonObject();
                payload.addProperty("idOrden", seleccion.getIdOrden());
                payload.addProperty("decision", decision);
                payload.addProperty("firmaAutorizador", firmaAutorizador);
                payload.addProperty("codigoMfa", codigoMfa);

                RespuestaServidor respuesta = conexionProxy.enviarPeticion("RESOLVER_ORDEN", sesion.getToken(), payload.toString());
                if (respuesta.isExito()) {
                    lbEstado.setText("");
                    AlertasUI.mostrarInfo(stage, "Orden resuelta", respuesta.getMensaje());
                    cargarOrdenes();
                } else {
                    String titulo = respuesta.getCodigo() == HTTP_FORBIDDEN ? "Alerta de Seguridad" : "Operación rechazada";
                    AlertasUI.mostrarError(stage, titulo, respuesta.getMensaje());
                }
            } finally {
                GestorLlaves.limpiar(codigoMfaChars);
            }
        } catch (IllegalArgumentException ex) {
            AlertasUI.mostrarAdvertencia(stage, "Validación", ex.getMessage());
        } catch (IOException | GeneralSecurityException ex) {
            AlertasUI.mostrarError(stage, "Error de resolución",
                    "Error al " + accionTexto.toLowerCase() + ": " + ex.getMessage());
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

        TableColumn<OrdenDTO, String> cSol = new TableColumn<>("Solicitante");
        cSol.setCellValueFactory(d -> new javafx.beans.property.SimpleStringProperty(d.getValue().getNombreSolicitante()));

        TableColumn<OrdenDTO, String> cMonto = new TableColumn<>("Monto");
        cMonto.setCellValueFactory(d -> new javafx.beans.property.SimpleStringProperty(d.getValue().getMonto()));

        TableColumn<OrdenDTO, String> cEstado = new TableColumn<>("Estado");
        cEstado.setCellValueFactory(d -> new javafx.beans.property.SimpleStringProperty(d.getValue().getEstado()));

        tvOrdenes.getColumns().addAll(cId, cSol, cMonto, cEstado);
        tvOrdenes.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY);
    }

    private void configurarTablaDetalle() {
        TableColumn<DetalleCampo, String> cCampo = new TableColumn<>("Campo");
        cCampo.setCellValueFactory(d -> new javafx.beans.property.SimpleStringProperty(d.getValue().getCampo()));
        cCampo.setMaxWidth(160);
        cCampo.setMinWidth(130);

        TableColumn<DetalleCampo, String> cValor = new TableColumn<>("Valor");
        cValor.setCellValueFactory(d -> new javafx.beans.property.SimpleStringProperty(d.getValue().getValor()));
        cValor.setCellFactory(col -> new TableCell<DetalleCampo, String>() {
            private final Text text = new Text();
            {
                text.wrappingWidthProperty().bind(col.widthProperty().subtract(16));
                setGraphic(text);
            }
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                text.setText(empty || item == null ? "" : item);
            }
        });

        tvDetalle.getColumns().addAll(cCampo, cValor);
        tvDetalle.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY);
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

    private void cargarDocumentos(int idOrden) {
        lvDocs.getItems().clear();
        docsActuales = null;
        try {
            JsonObject payload = new JsonObject();
            payload.addProperty("idOrden", idOrden);
            RespuestaServidor resp = conexionProxy.enviarPeticion("OBTENER_DOCUMENTOS", sesion.getToken(), payload.toString());
            if (resp.isExito()) {
                docsActuales = GSON.fromJson(resp.getPayloadJson(), new TypeToken<List<DocumentoDTO>>(){}.getType());
                for (DocumentoDTO d : docsActuales) {
                    lvDocs.getItems().add(d.getNombreArchivo() + " [" + d.getTipoArchivo() + "]");
                }
            } else {
                AlertasUI.mostrarAdvertencia(stage, "Documentos", resp.getMensaje());
            }
        } catch (IOException | GeneralSecurityException | JsonParseException ex) {
            AlertasUI.mostrarError(stage, "Error de documentos", "Error cargando documentos: " + ex.getMessage());
        }
    }
    
    private char[] solicitarCodigo(OrdenDTO sel, String accionTexto) throws IOException, GeneralSecurityException {
        JsonObject payload = new JsonObject();
        payload.addProperty("idOrden", sel.getIdOrden());
        RespuestaServidor mfaResp = conexionProxy.enviarPeticion("SOLICITAR_MFA_AUTORIZACION", sesion.getToken(), payload.toString());
        if (!mfaResp.isExito()) {
            AlertasUI.mostrarError(stage, "Error MFA", mfaResp.getMensaje());
            return null;
        }
        return TecladoVirtual.pedirCodigo(
                this.stage,
                "MFA de Autorización",
                "Verificación de Seguridad para " + accionTexto + " Orden #" + sel.getIdOrden());
    }
}
