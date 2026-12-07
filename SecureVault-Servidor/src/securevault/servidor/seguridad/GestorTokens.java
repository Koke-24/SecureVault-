package securevault.servidor.seguridad;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Gestor de tokens JWT ([Header].[Payload].[Signature]) con soporte de revocación en MySQL.
 */
public class GestorTokens {

    private final String secretKey;
    private final long expiracionMinutos;

    public GestorTokens(String secretKey, long expiracionMinutos) {
        this.secretKey = secretKey;
        this.expiracionMinutos = expiracionMinutos;
    }

    public String generarToken(int idUsuario, String username, String rol) throws Exception {
        String headerJson = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";
        String headerB64 = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(headerJson.getBytes(StandardCharsets.UTF_8));

        long expSeconds = Instant.now().plusSeconds(expiracionMinutos * 60).getEpochSecond();
        JsonObject payload = new JsonObject();
        payload.addProperty("uid", idUsuario);
        payload.addProperty("sub", username);
        payload.addProperty("role", rol);
        payload.addProperty("jti", UUID.randomUUID().toString());
        payload.addProperty("exp", expSeconds);

        String payloadB64 = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(payload.toString().getBytes(StandardCharsets.UTF_8));

        String datosAFirmar = headerB64 + "." + payloadB64;
        String firma = generarFirmaHmacB64Url(datosAFirmar);
        return datosAFirmar + "." + firma;
    }

    public JsonObject validarYExtraerPayload(String token, Connection conn) {
        try {
            if (!Validador.esJwtFormatoValido(token)) {
                return null;
            }
            String[] partes = token.split("\\.");
            if (partes.length != 3) {
                return null;
            }
            String datosRecibidos = partes[0] + "." + partes[1];
            String firmaCalculada = generarFirmaHmacB64Url(datosRecibidos);
            if (!MessageDigest.isEqual(
                    firmaCalculada.getBytes(StandardCharsets.UTF_8),
                    partes[2].getBytes(StandardCharsets.UTF_8))) {
                System.out.println("[JWT] Rechazado: firma inválida (posible manipulación).");
                return null;
            }

            String payloadJson = new String(Base64.getUrlDecoder().decode(partes[1]), StandardCharsets.UTF_8);
            JsonObject claims = JsonParser.parseString(payloadJson).getAsJsonObject();
            long exp = claims.get("exp").getAsLong();
            if (exp < Instant.now().getEpochSecond()) {
                System.out.println("[JWT] Rechazado: token expirado.");
                return null;
            }

            if (estaRevocado(token, conn)) {
                System.out.println("[JWT] Rechazado: token revocado.");
                return null;
            }
            return claims;
        } catch (Exception e) {
            return null;
        }
    }

    public void revocarToken(String token, Connection conn) throws Exception {
        String tokenHash = FirmaDigitalUtil.sha256Hex(token);
        String[] partes = token.split("\\.");
        long expEpoch = Instant.now().plusSeconds(expiracionMinutos * 60).getEpochSecond();
        if (partes.length == 3) {
            String payloadJson = new String(Base64.getUrlDecoder().decode(partes[1]), StandardCharsets.UTF_8);
            JsonObject claims = JsonParser.parseString(payloadJson).getAsJsonObject();
            if (claims.has("exp")) {
                expEpoch = claims.get("exp").getAsLong();
            }
        }
        String sql = "INSERT IGNORE INTO tokens_revocados (token_hash, fecha_revocacion, fecha_expiracion) VALUES (?, NOW(), ?)";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, tokenHash);
            ps.setTimestamp(2, Timestamp.from(Instant.ofEpochSecond(expEpoch)));
            ps.executeUpdate();
        }
    }

    private boolean estaRevocado(String token, Connection conn) throws Exception {
        String tokenHash = FirmaDigitalUtil.sha256Hex(token);
        String sql = "SELECT 1 FROM tokens_revocados WHERE token_hash = ? LIMIT 1";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, tokenHash);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }

    private String generarFirmaHmacB64Url(String datos) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secretKey.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        byte[] hash = mac.doFinal(datos.getBytes(StandardCharsets.UTF_8));
        return Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
    }
}
