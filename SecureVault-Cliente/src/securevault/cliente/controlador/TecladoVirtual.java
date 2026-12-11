/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.cliente.controlador;

import javafx.scene.layout.VBox;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.layout.GridPane;
import javafx.stage.Window;

/**
 *
 * @author totea
 */
public class TecladoVirtual extends VBox {
    
    public static final int LONGITUD = 6;

    private final char[] buffer = new char[LONGITUD];
    private int cantidad = 0;
    private final Label lbPantalla = new Label();
    private final GridPane grid = new GridPane();
    private Runnable alCambiar;

    public TecladoVirtual() {
        super(10);
        setAlignment(Pos.CENTER);
        lbPantalla.setStyle("-fx-font-size: 24px; -fx-padding: 6 0 6 0;");
        grid.setHgap(8);
        grid.setVgap(8);
        grid.setAlignment(Pos.CENTER);
        getChildren().addAll(lbPantalla, grid);
        construirTeclas();
        actualizarPantalla();
    }

    private void construirTeclas() {
        grid.getChildren().clear();
        List<Character> digitos = new ArrayList<>();
        for (char c = '0'; c <= '9'; c++) {
            digitos.add(c);
        }
        Collections.shuffle(digitos, new SecureRandom());

        for (int i = 0; i < 9; i++) {
            grid.add(crearTecla(digitos.get(i)), i % 3, i / 3);
        }
        Button borrar = crearBoton("Borrar");
        borrar.setOnAction(e -> borrarUltimo());
        Button limpiar = crearBoton("Limpiar");
        limpiar.setOnAction(e -> limpiar());

        grid.add(borrar, 0, 3);
        grid.add(crearTecla(digitos.get(9)), 1, 3);
        grid.add(limpiar, 2, 3);
    }

    private Button crearTecla(final char digito) {
        Button b = crearBoton(String.valueOf(digito));
        b.setOnAction(e -> agregar(digito));
        return b;
    }

    private Button crearBoton(String texto) {
        Button b = new Button(texto);
        b.setPrefSize(76, 44);
        b.setFocusTraversable(false);
        return b;
    }

    private void agregar(char digito) {
        if (cantidad < LONGITUD) {
            buffer[cantidad++] = digito;
            actualizarPantalla();
            notificar();
        }
    }

    private void borrarUltimo() {
        if (cantidad > 0) {
            buffer[--cantidad] = '\0';
            actualizarPantalla();
            notificar();
        }
    }

    public void limpiar() {
        Arrays.fill(buffer, '\0');
        cantidad = 0;
        construirTeclas();
        actualizarPantalla();
        notificar();
    }

    public boolean estaCompleto() {
        return cantidad == LONGITUD;
    }

    public char[] obtenerCodigo() {
        return estaCompleto() ? Arrays.copyOf(buffer, LONGITUD) : null;
    }

    public void setAlCambiar(Runnable accion) {
        this.alCambiar = accion;
    }

    private void notificar() {
        if (alCambiar != null) {
            alCambiar.run();
        }
    }

    private void actualizarPantalla() {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < LONGITUD; i++) {
            sb.append(i < cantidad ? "\u25CF" : "\u25CB");
            if (i < LONGITUD - 1) {
                sb.append(' ');
            }
        }
        lbPantalla.setText(sb.toString());
    }

    public static char[] pedirCodigo(Window owner, String titulo, String encabezado) {
        Dialog<char[]> dialogo = new Dialog<>();
        dialogo.initOwner(owner);
        dialogo.setTitle(titulo);
        dialogo.setHeaderText(encabezado);

        final TecladoVirtual teclado = new TecladoVirtual();
        dialogo.getDialogPane().setContent(teclado);
        dialogo.getDialogPane().getButtonTypes().addAll(ButtonType.OK, ButtonType.CANCEL);

        final Node btnOk = dialogo.getDialogPane().lookupButton(ButtonType.OK);
        btnOk.setDisable(true);
        teclado.setAlCambiar(() -> btnOk.setDisable(!teclado.estaCompleto()));
        dialogo.setResultConverter(tipo -> tipo == ButtonType.OK ? teclado.obtenerCodigo() : null);

        try {
            Optional<char[]> resultado = dialogo.showAndWait();
            return resultado.isPresent() ? resultado.get() : null;
        } finally {
            teclado.limpiar();
        }
    }
}
