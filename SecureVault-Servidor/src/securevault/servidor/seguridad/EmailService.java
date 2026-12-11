package securevault.servidor.seguridad;

import java.util.Properties;
import javax.mail.Authenticator;
import javax.mail.Message;
import javax.mail.PasswordAuthentication;
import javax.mail.Session;
import javax.mail.Transport;
import javax.mail.internet.InternetAddress;
import javax.mail.internet.MimeMessage;
import securevault.servidor.core.ConfigServidor;

/**
 * Servicio de envío de códigos MFA por correo SMTP (patrón JavaFXNoRepudio),
 * leyendo credenciales desde variables de entorno o servidor.properties.
 */
public class EmailService {

    private final ConfigServidor config;

    public EmailService(ConfigServidor config) {
        this.config = config;
    }

    public void enviarCorreoMfaAsync(String destinatario, String codigoMfa) {
        if (!config.isSmtpHabilitado()) {
            System.out.println("[MFA-EMAIL] SMTP deshabilitado en configuración; código disponible en consola.");
            return;
        }
        String remitente = config.getSmtpRemitente();
        char[] clave = config.getSmtpClave();
        if (remitente.isEmpty() || clave.length == 0 || destinatario == null || !destinatario.contains("@")) {
            ReadOnceUtil.limpiar(clave);
            System.out.println("[MFA-EMAIL] Faltan credenciales SMTP o correo destino inválido.");
            return;
        }

        new Thread(() -> {
            try {
                enviarCorreoMfa(destinatario, codigoMfa, remitente, new String(clave));
            } finally {
                ReadOnceUtil.limpiar(clave);
            }
        }, "SecureVault-SMTP").start();
    }

    private void enviarCorreoMfa(String destinatario, String codigoMfa, String remitente, String password) {
        Properties props = new Properties();
        props.put("mail.smtp.auth", "true");
        props.put("mail.smtp.starttls.enable", "true");
        props.put("mail.smtp.host", config.getSmtpHost());
        props.put("mail.smtp.port", config.getSmtpPuerto());
        props.put("mail.smtp.ssl.protocols", "TLSv1.2");

        Session session = Session.getInstance(props, new Authenticator() {
            @Override
            protected PasswordAuthentication getPasswordAuthentication() {
                return new PasswordAuthentication(remitente, password);
            }
        });

        try {
            Message mensaje = new MimeMessage(session);
            mensaje.setFrom(new InternetAddress(remitente, "SecureVault Seguridad"));
            mensaje.setRecipients(Message.RecipientType.TO, InternetAddress.parse(destinatario));
            mensaje.setSubject("Código de verificación MFA - SecureVault");
            mensaje.setContent(generarPlantillaHtml(codigoMfa), "text/html; charset=utf-8");
            Transport.send(mensaje);
            System.out.println("[MFA-EMAIL] Correo MFA enviado exitosamente a: " + destinatario);
        } catch (javax.mail.MessagingException | java.io.UnsupportedEncodingException ex) {
            System.err.println("[MFA-EMAIL] Error al enviar correo MFA: " + ex.getMessage());
        }
    }

    private String generarPlantillaHtml(String codigo) {
        return "<div style='font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto; border: 1px solid #e0e0e0; border-radius: 8px; overflow: hidden;'>"
             + "    <div style='background-color: #1565c0; padding: 20px; text-align: center;'>"
             + "        <h2 style='color: white; margin: 0;'>SecureVault</h2>"
             + "    </div>"
             + "    <div style='padding: 30px; text-align: center; color: #333333;'>"
             + "        <p style='font-size: 16px;'>Se ha solicitado una verificación MFA en tu cuenta:</p>"
             + "        <div style='margin: 25px 0;'>"
             + "            <span style='font-size: 30px; font-weight: bold; letter-spacing: 8px; color: #1565c0; background-color: #f5f7fa; padding: 14px 24px; border-radius: 8px;'>"
             +                  codigo
             + "            </span>"
             + "        </div>"
             + "        <p style='font-size: 13px; color: #777777;'>Este código expira en 2 minutos.</p>"
             + "    </div>"
             + "</div>";
    }
}
