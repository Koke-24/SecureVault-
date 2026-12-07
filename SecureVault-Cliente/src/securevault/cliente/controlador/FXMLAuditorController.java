package securevault.cliente.controlador;

import com.google.gson.Gson;
import com.google.gson.reflect.TypeToken;
import java.net.URL;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;
import java.util.ResourceBundle;
import javafx.collections.FXCollections;
import javafx.event.ActionEvent;
import javafx.fxml.FXML;
import javafx.fxml.FXMLLoader;
import javafx.fxml.Initializable;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.DatePicker;
import javafx.scene.control.Label;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.stage.Stage;
import securevault.cliente.modelo.RegistroBitacoraDTO;
import securevault.cliente.modelo.RespuestaServidor;
import securevault.cliente.modelo.SesionActual;
import securevault.cliente.red.ConexionProxy;
import securevault.cliente.seguridad.GestorLlaves;

/**
 * Controlador FXML para el rol OFICIAL DE SEGURIDAD / AUDITOR.
 */
public class FXMLAuditorController implements Initializable {

    private static final Gson GSON = new Gson();
    private static final String HASH_GENESIS =
            "0000000000000000000000000000000000000000000000000000000000000000";

    @FXML private Label lbHeader;
    @FXML private TableView<RegistroBitacoraDTO> tvBitacora;
    @FXML private DatePicker dpFechaFiltro;
    @FXML private Label lbResultado;

    private Stage stage;
    private GestorLlaves gestorLlaves;
    private ConexionProxy conexionProxy;
    private SesionActual sesion;
    private List<RegistroBitacoraDTO> todosLosRegistros = new ArrayList<>();

    @Override
    public void initialize(URL url, ResourceBundle rb) {
        configurarTabla();
    }

    public void inicializar(Stage stage, GestorLlaves gestorLlaves, ConexionProxy conexionProxy, SesionActual sesion) {
        this.stage = stage;
        this.gestorLlaves = gestorLlaves;
        this.conexionProxy = conexionProxy;
        this.sesion = sesion;
        lbHeader.setText("AUDITOR: " + sesion.usuario + " | Verificación de Integridad (Tampering)");
        cargarBitacora();
    }

    @FXML
    private void handleBtnCargar(ActionEvent event) {
        cargarBitacora();
    }

    @FXML
    private void handleFiltroFecha(ActionEvent event) {
        aplicarFiltro();
    }

    @FXML
    private void handleBtnLimpiarFiltro(ActionEvent event) {
        dpFechaFiltro.setValue(null);
        aplicarFiltro();
    }

    @FXML
    private void handleBtnValidar(ActionEvent event) {
        List<RegistroBitacoraDTO> visibles = tvBitacora.getItems();
        if (visibles == null || visibles.isEmpty()) {
            lbResultado.setText("No hay registros mostrados para validar.");
            return;
        }
        int validos = 0;
        int invalidos = 0;

        for (int i = 0; i < visibles.size(); i++) {
            RegistroBitacoraDTO reg = visibles.get(i);
            boolean cadenaOk;
            if (i == 0) {
                cadenaOk = (reg.idRegistro == 1) ? HASH_GENESIS.equals(reg.hashAnterior) : (reg.hashAnterior != null && reg.hashAnterior.length() == 64);
            } else {
                RegistroBitacoraDTO prev = visibles.get(i - 1);
                cadenaOk = (prev.idRegistro + 1 == reg.idRegistro) ? prev.hashRegistro.equals(reg.hashAnterior) : true;
            }

            boolean hashOk;
            try {
                String uidStr = (reg.idUsuario == null) ? "0" : String.valueOf(reg.idUsuario);
                String datos = reg.hashAnterior + "|" + reg.fecha + "|" + uidStr + "|" + reg.accion + "|" + reg.detalle;
                String calculado = GestorLlaves.sha256Hex(datos);
                hashOk = calculado.equals(reg.hashRegistro);
            } catch (Exception ignored) {
                hashOk = false;
            }

            if (cadenaOk && hashOk) {
                reg.estadoValidacion = "VÁLIDO";
                validos++;
            } else {
                reg.estadoValidacion = "NO VÁLIDO (TAMPERING)";
                invalidos++;
            }
        }

        tvBitacora.refresh();
        lbResultado.setText("Auditoría completada — Mostrados: " + visibles.size()
                + " | Válidos: " + validos + " | No válidos (Tampering): " + invalidos);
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
            lbResultado.setText("Error regresando a login: " + ex.getMessage());
        }
    }

    private void configurarTabla() {
        TableColumn<RegistroBitacoraDTO, Number> cId = new TableColumn<>("ID");
        cId.setCellValueFactory(d -> new javafx.beans.property.SimpleLongProperty(d.getValue().idRegistro));
        cId.setMaxWidth(60);

        TableColumn<RegistroBitacoraDTO, String> cFecha = new TableColumn<>("Fecha");
        cFecha.setCellValueFactory(d -> new javafx.beans.property.SimpleStringProperty(d.getValue().fecha));

        TableColumn<RegistroBitacoraDTO, String> cAccion = new TableColumn<>("Acción");
        cAccion.setCellValueFactory(d -> new javafx.beans.property.SimpleStringProperty(d.getValue().accion));

        TableColumn<RegistroBitacoraDTO, String> cDetalle = new TableColumn<>("Detalle");
        cDetalle.setCellValueFactory(d -> new javafx.beans.property.SimpleStringProperty(d.getValue().detalle));

        TableColumn<RegistroBitacoraDTO, String> cHash = new TableColumn<>("Hash Registro");
        cHash.setCellValueFactory(d -> new javafx.beans.property.SimpleStringProperty(d.getValue().hashRegistro));

        TableColumn<RegistroBitacoraDTO, String> cEstado = new TableColumn<>("Resultado Validación");
        cEstado.setCellValueFactory(d -> new javafx.beans.property.SimpleStringProperty(d.getValue().estadoValidacion));
        cEstado.setCellFactory(col -> new TableCell<RegistroBitacoraDTO, String>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setText(null);
                    setStyle("");
                } else {
                    setText(item);
                    if (item.startsWith("VÁLIDO")) {
                        setStyle("-fx-text-fill: #1b5e20; -fx-font-weight: bold;");
                    } else if (item.startsWith("NO VÁLIDO")) {
                        setStyle("-fx-text-fill: #b71c1c; -fx-font-weight: bold; -fx-background-color: #ffebee;");
                    } else {
                        setStyle("");
                    }
                }
            }
        });

        tvBitacora.getColumns().addAll(cId, cFecha, cAccion, cDetalle, cHash, cEstado);
        tvBitacora.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY);
    }

    private void cargarBitacora() {
        try {
            RespuestaServidor resp = conexionProxy.enviarPeticion("AUDITAR_BITACORA", sesion.token, "{}");
            if (resp.exito) {
                todosLosRegistros = GSON.fromJson(resp.payloadJson, new TypeToken<List<RegistroBitacoraDTO>>(){}.getType());
                aplicarFiltro();
                lbResultado.setText("Se cargaron " + todosLosRegistros.size() + " registros. Presione 'Validar' para verificar cada elemento.");
            } else {
                lbResultado.setText(resp.mensaje);
            }
        } catch (Exception ex) {
            lbResultado.setText("Error cargando bitácora: " + ex.getMessage());
        }
    }

    private void aplicarFiltro() {
        LocalDate fechaSel = dpFechaFiltro.getValue();
        if (fechaSel == null) {
            tvBitacora.setItems(FXCollections.observableArrayList(todosLosRegistros));
            return;
        }
        String prefijo = fechaSel.toString();
        List<RegistroBitacoraDTO> filtrados = new ArrayList<>();
        for (RegistroBitacoraDTO r : todosLosRegistros) {
            if (r.fecha != null && r.fecha.startsWith(prefijo)) {
                filtrados.add(r);
            }
        }
        tvBitacora.setItems(FXCollections.observableArrayList(filtrados));
        lbResultado.setText("Mostrando " + filtrados.size() + " de " + todosLosRegistros.size() + " registros para " + prefijo + ".");
    }
}
