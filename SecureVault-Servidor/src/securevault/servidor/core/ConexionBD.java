/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.servidor.core;

import java.io.FileInputStream;
import java.io.IOException;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.Properties;

/**
 *
 * @author totea
 */
public class ConexionBD {
    
    private static final String ARCHIVO_CONFIG = "servidor.properties";

    private final String url;
    private final String usuario;
    private final String clave;

    public ConexionBD() throws IOException {
        Properties props = new Properties();
        java.io.File externo = new java.io.File(ARCHIVO_CONFIG);
        if (externo.exists()) {
            try (FileInputStream in = new FileInputStream(externo)) {
                props.load(in);
            }
        } else {
            try (java.io.InputStream in = ConexionBD.class.getResourceAsStream(ARCHIVO_CONFIG)) {
                if (in == null) {
                    throw new IOException("No se encontró " + ARCHIVO_CONFIG);
                }
                props.load(in);
            }
        }
        this.url = props.getProperty("db.url");
        this.usuario = props.getProperty("db.usuario");
        this.clave = props.getProperty("db.clave");
    }

    public Connection obtenerConexion() throws SQLException {
        return DriverManager.getConnection(url, usuario, clave);
    }
}
