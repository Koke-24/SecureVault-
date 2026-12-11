package securevault.cliente.controlador;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.google.gson.reflect.TypeToken;
import java.awt.Desktop;
import java.io.File;
import java.net.URL;
import java.nio.file.Files;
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
import javafx.scene.control.Alert;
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

    private static final Gson GSON = new Gson();

    @FXML private Label lbHeader;
    @FXML private TableView<OrdenDTO> tvOrdenes;
    @FXML private TableView<DetalleCampo> tvDetalle;
    @FXML private ListView<String> lvDocs;
    @FXML private Label lbEstado;

    public static final class DetalleCampo {
        public final String campo;
        public final String valor;

        public DetalleCampo(String campo, String valor) {
            this.campo = campo;
            this.valor = valor;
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
                    new DetalleCampo("ID Orden", String.valueOf(sel.idOrden)),
                    new DetalleCampo("Estado", sel.estado),
                    new DetalleCampo("Solicitante", sel.nombreSolicitante),
                    new DetalleCampo("Monto", "$" + sel.monto),
                    new DetalleCampo("Beneficiario", sel.beneficiario),
                    new DetalleCampo("Descripción", sel.descripcion),
                    new DetalleCampo("Fecha Creación", sel.fechaCreacion),
                    new DetalleCampo("Autorizador", sel.nombreAutorizador != null ? sel.nombreAutorizador : "-"),
                    new DetalleCampo("Fecha Resolución", sel.fechaResolucion != null ? sel.fechaResolucion : "-"),
                    new DetalleCampo("Firma Solicitante", sel.firmaSolicitante)
            ));
            cargarDocumentos(sel.idOrden);
        });
    }

    public void inicializar(Stage stage, GestorLlaves gestorLlaves, ConexionProxy conexionProxy, SesionActual sesion) {
        this.stage = stage;
        this.gestorLlaves = gestorLlaves;
        this.conexionProxy = conexionProxy;
        this.sesion = sesion;
        lbHeader.setText("AUTORIZADOR: " + sesion.usuario + " | Evaluación y No Repudio");
        cargarOrdenes();
    }

    @FXML
    private void handleBtnAbrirDoc(ActionEvent event) {
        int idx = lvDocs.getSelectionModel().getSelectedIndex();
        if (idx < 0 || docsActuales == null || idx >= docsActuales.size()) {
            lbEstado.setText("Seleccione un documento de la lista.");
            return;
        }
        DocumentoDTO doc = docsActuales.get(idx);
        try {
            byte[] bytes = Base64.getDecoder().decode(doc.contenidoBase64);
            String nombreBase = new File(doc.nombreArchivo).getName().replaceAll("[^a-zA-Z0-9._-]", "_");
            File temp = File.createTempFile("sv_doc_" + doc.idDocumento + "_", "_" + nombreBase);
            temp.deleteOnExit();
            Files.write(temp.toPath(), bytes);
            if (Desktop.isDesktopSupported()) {
                Desktop.getDesktop().open(temp);
            } else {
                lbEstado.setText("Documento guardado en: " + temp.getAbsolutePath());
            }
        } catch (Exception ex) {
            lbEstado.setText("No se pudo abrir el documento: " + ex.getMessage());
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
            lbEstado.setText("Seleccione una orden.");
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
                        sesion.usuario, seleccion.obtenerCadenaFirmaAutorizador(decision));

                JsonObject payload = new JsonObject();
                payload.addProperty("idOrden", seleccion.idOrden);
                payload.addProperty("decision", decision);
                payload.addProperty("firmaAutorizador", firmaAutorizador);
                payload.addProperty("codigoMfa", codigoMfa);

                RespuestaServidor respuesta = conexionProxy.enviarPeticion("RESOLVER_ORDEN", sesion.token, payload.toString());
                lbEstado.setText(respuesta.mensaje);
                if (respuesta.exito) {
                    cargarOrdenes();
                } else if (respuesta.codigo == 403) {
                    mostrarAlertaSeguridad(respuesta.mensaje);
                }
            } finally {
                GestorLlaves.limpiar(codigoMfaChars);
            }
        } catch (Exception ex) {
            lbEstado.setText("Error al " + accionTexto.toLowerCase() + ": " + ex.getMessage());
        }
    }

    private void mostrarAlertaSeguridad(String mensaje) {
        Alert alerta = new Alert(Alert.AlertType.ERROR);
        alerta.initOwner(stage);
        alerta.setTitle("Alerta de Seguridad");
        alerta.setHeaderText("Operación bloqueada por el Servidor");
        alerta.setContentText(mensaje);
        alerta.showAndWait();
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

        TableColumn<OrdenDTO, String> cSol = new TableColumn<>("Solicitante");
        cSol.setCellValueFactory(d -> new javafx.beans.property.SimpleStringProperty(d.getValue().nombreSolicitante));

        TableColumn<OrdenDTO, String> cMonto = new TableColumn<>("Monto");
        cMonto.setCellValueFactory(d -> new javafx.beans.property.SimpleStringProperty(d.getValue().monto));

        TableColumn<OrdenDTO, String> cEstado = new TableColumn<>("Estado");
        cEstado.setCellValueFactory(d -> new javafx.beans.property.SimpleStringProperty(d.getValue().estado));

        tvOrdenes.getColumns().addAll(cId, cSol, cMonto, cEstado);
        tvOrdenes.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY);
    }

    private void configurarTablaDetalle() {
        TableColumn<DetalleCampo, String> cCampo = new TableColumn<>("Campo");
        cCampo.setCellValueFactory(d -> new javafx.beans.property.SimpleStringProperty(d.getValue().campo));
        cCampo.setMaxWidth(160);
        cCampo.setMinWidth(130);

        TableColumn<DetalleCampo, String> cValor = new TableColumn<>("Valor");
        cValor.setCellValueFactory(d -> new javafx.beans.property.SimpleStringProperty(d.getValue().valor));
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

    private void cargarDocumentos(int idOrden) {
        lvDocs.getItems().clear();
        docsActuales = null;
        try {
            JsonObject payload = new JsonObject();
            payload.addProperty("idOrden", idOrden);
            RespuestaServidor resp = conexionProxy.enviarPeticion("OBTENER_DOCUMENTOS", sesion.token, payload.toString());
            if (resp.exito) {
                docsActuales = GSON.fromJson(resp.payloadJson, new TypeToken<List<DocumentoDTO>>(){}.getType());
                for (DocumentoDTO d : docsActuales) {
                    lvDocs.getItems().add(d.nombreArchivo + " [" + d.tipoArchivo + "]");
                }
            } else {
                lbEstado.setText(resp.mensaje);
            }
        } catch (Exception ex) {
            lbEstado.setText("Error cargando documentos: " + ex.getMessage());
        }
    }
    
    private char[] solicitarCodigo(OrdenDTO sel, String accionTexto) throws Exception {
        RespuestaServidor mfaResp = conexionProxy.enviarPeticion("SOLICITAR_MFA_AUTORIZACION", sesion.token, "{}");
        if (!mfaResp.exito) {
            lbEstado.setText(mfaResp.mensaje);
            return null;
        }
        return TecladoVirtual.pedirCodigo(
                this.stage,
                "MFA de Autorización",
                "Verificación de Seguridad para " + accionTexto + " Orden #" + sel.idOrden);
    }
}
