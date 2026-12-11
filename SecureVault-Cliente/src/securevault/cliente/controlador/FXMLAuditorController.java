package securevault.cliente.controlador;

import com.google.gson.Gson;
import com.google.gson.JsonParseException;
import com.google.gson.reflect.TypeToken;
import java.io.IOException;
import java.net.URL;
import java.security.GeneralSecurityException;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;
import java.util.ResourceBundle;
import javafx.collections.FXCollections;
import javafx.event.ActionEvent;
import javafx.fxml.FXML;
import javafx.fxml.Initializable;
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
        lbHeader.setText("AUDITOR: " + sesion.getUsuario() + " | Verificación de Integridad (Tampering)");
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
        if (todosLosRegistros == null || todosLosRegistros.isEmpty()) {
            AlertasUI.mostrarAdvertencia(stage, "Auditoría", "No hay registros cargados para validar.");
            return;
        }
        auditarCadenaCompleta();

        List<RegistroBitacoraDTO> visibles = tvBitacora.getItems();
        int validosVisibles = 0;
        int invalidosVisibles = 0;
        for (RegistroBitacoraDTO registro : visibles) {
            if ("VÁLIDO".equals(registro.getEstadoValidacion())) {
                validosVisibles++;
            } else {
                invalidosVisibles++;
            }
        }

        tvBitacora.refresh();
        lbResultado.setText("Auditoría completada — Mostrados: " + visibles.size()
                + " | Válidos: " + validosVisibles + " | No válidos (Tampering): " + invalidosVisibles);
    }

    private void auditarCadenaCompleta() {
        boolean cadenaIntacta = true;
        for (int indice = 0; indice < todosLosRegistros.size(); indice++) {
            RegistroBitacoraDTO registro = todosLosRegistros.get(indice);
            boolean enlaceValido;
            if (indice == 0) {
                enlaceValido = registro.getIdRegistro() == 1 && HASH_GENESIS.equals(registro.getHashAnterior());
            } else {
                RegistroBitacoraDTO anterior = todosLosRegistros.get(indice - 1);
                enlaceValido = anterior.getIdRegistro() + 1 == registro.getIdRegistro()
                        && anterior.getHashRegistro() != null
                        && anterior.getHashRegistro().equals(registro.getHashAnterior());
            }

            boolean hashValido = verificarHashRegistro(registro);
            if (!enlaceValido || !hashValido) {
                cadenaIntacta = false;
                registro.setEstadoValidacion("NO VÁLIDO (TAMPERING)");
            } else if (!cadenaIntacta) {
                registro.setEstadoValidacion("NO VÁLIDO (CADENA ROTA)");
            } else {
                registro.setEstadoValidacion("VÁLIDO");
            }
        }
    }

    private boolean verificarHashRegistro(RegistroBitacoraDTO registro) {
        try {
            String usuarioTexto = (registro.getIdUsuario() == null) ? "0" : String.valueOf(registro.getIdUsuario());
            String datos = registro.getHashAnterior() + "|" + registro.getFecha() + "|" + usuarioTexto
                    + "|" + registro.getAccion() + "|" + registro.getDetalle();
            String calculado = GestorLlaves.sha256Hex(datos);
            return calculado.equals(registro.getHashRegistro());
        } catch (GeneralSecurityException ex) {
            System.err.println("[AUDITOR] Error verificando hash SHA-256: " + ex.getMessage());
            return false;
        }
    }

    @FXML
    private void handleBtnLogout(ActionEvent event) {
        NavegacionUI.cerrarSesion(stage, conexionProxy, sesion, lbResultado);
    }

    private void configurarTabla() {
        TableColumn<RegistroBitacoraDTO, Number> cId = new TableColumn<>("ID");
        cId.setCellValueFactory(d -> new javafx.beans.property.SimpleLongProperty(d.getValue().getIdRegistro()));
        cId.setMaxWidth(60);

        TableColumn<RegistroBitacoraDTO, String> cFecha = new TableColumn<>("Fecha");
        cFecha.setCellValueFactory(d -> new javafx.beans.property.SimpleStringProperty(d.getValue().getFecha()));

        TableColumn<RegistroBitacoraDTO, String> cAccion = new TableColumn<>("Acción");
        cAccion.setCellValueFactory(d -> new javafx.beans.property.SimpleStringProperty(d.getValue().getAccion()));

        TableColumn<RegistroBitacoraDTO, String> cDetalle = new TableColumn<>("Detalle");
        cDetalle.setCellValueFactory(d -> new javafx.beans.property.SimpleStringProperty(d.getValue().getDetalle()));

        TableColumn<RegistroBitacoraDTO, String> cHash = new TableColumn<>("Hash Registro");
        cHash.setCellValueFactory(d -> new javafx.beans.property.SimpleStringProperty(d.getValue().getHashRegistro()));

        TableColumn<RegistroBitacoraDTO, String> cEstado = new TableColumn<>("Resultado Validación");
        cEstado.setCellValueFactory(d -> new javafx.beans.property.SimpleStringProperty(d.getValue().getEstadoValidacion()));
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
            RespuestaServidor resp = conexionProxy.enviarPeticion("AUDITAR_BITACORA", sesion.getToken(), "{}");
            if (resp.isExito()) {
                todosLosRegistros = GSON.fromJson(resp.getPayloadJson(), new TypeToken<List<RegistroBitacoraDTO>>(){}.getType());
                aplicarFiltro();
                lbResultado.setText("Se cargaron " + todosLosRegistros.size() + " registros. Presione 'Validar' para verificar cada elemento.");
            } else {
                AlertasUI.mostrarAdvertencia(stage, "Consulta de bitácora", resp.getMensaje());
            }
        } catch (IOException | GeneralSecurityException | JsonParseException ex) {
            AlertasUI.mostrarError(stage, "Error de bitácora", "Error cargando bitácora: " + ex.getMessage());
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
            if (r.getFecha() != null && r.getFecha().startsWith(prefijo)) {
                filtrados.add(r);
            }
        }
        tvBitacora.setItems(FXCollections.observableArrayList(filtrados));
        lbResultado.setText("Mostrando " + filtrados.size() + " de " + todosLosRegistros.size() + " registros para " + prefijo + ".");
    }
}
