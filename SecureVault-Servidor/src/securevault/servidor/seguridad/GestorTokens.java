package securevault.servidor.seguridad;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonSyntaxException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Gestor de tokens JWT ([Header].[Payload].[Signature]) con validación estricta de algoritmo y revocación en MySQL.
 */
public class GestorTokens {

    private static final String ALG_PERMITIDO = "HS256";
    private static final String TYP_PERMITIDO = "JWT";

    private final String secretKey;
    private final long expiracionMinutos;

    public GestorTokens(String secretKey, long expiracionMinutos) {
        this.secretKey = secretKey;
        this.expiracionMinutos = expiracionMinutos;
    }

    public String generarToken(int idUsuario, String username, String rol) throws GeneralSecurityException {
        String headerJson = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";
        String headerBase64 = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(headerJson.getBytes(StandardCharsets.UTF_8));

        long expSeconds = Instant.now().plusSeconds(expiracionMinutos * 60).getEpochSecond();
        JsonObject payload = new JsonObject();
        payload.addProperty("uid", idUsuario);
        payload.addProperty("sub", username);
        payload.addProperty("role", rol);
        payload.addProperty("jti", UUID.randomUUID().toString());
        payload.addProperty("exp", expSeconds);

        String payloadBase64 = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(payload.toString().getBytes(StandardCharsets.UTF_8));

        String datosAFirmar = headerBase64 + "." + payloadBase64;
        String firma = generarFirmaHmacBase64Url(datosAFirmar);
        return datosAFirmar + "." + firma;
    }

    public JsonObject validarYExtraerPayload(String token, Connection conexion) {
        try {
            if (!Validador.esJwtFormatoValido(token)) {
                return null;
            }
            String[] partes = token.split("\\.");
            if (partes.length != 3 || !esHeaderValido(partes[0])) {
                return null;
            }

            String datosRecibidos = partes[0] + "." + partes[1];
            String firmaCalculada = generarFirmaHmacBase64Url(datosRecibidos);
            if (!MessageDigest.isEqual(
                    firmaCalculada.getBytes(StandardCharsets.UTF_8),
                    partes[2].getBytes(StandardCharsets.UTF_8))) {
                System.out.println("[JWT] Rechazado: firma inválida (posible manipulación).");
                return null;
            }

            JsonObject claims = parsearYValidarClaims(partes[1]);
            if (claims == null) {
                return null;
            }

            long expiracion = claims.get("exp").getAsLong();
            if (expiracion < Instant.now().getEpochSecond()) {
                System.out.println("[JWT] Rechazado: token expirado.");
                return null;
            }

            if (estaRevocado(token, conexion)) {
                System.out.println("[JWT] Rechazado: token revocado.");
                return null;
            }
            return claims;
        } catch (GeneralSecurityException | SQLException | IllegalArgumentException | JsonSyntaxException ex) {
            return null;
        }
    }

    public void revocarToken(String token, Connection conexion) throws SQLException, GeneralSecurityException {
        String tokenHash = FirmaDigitalUtil.sha256Hex(token);
        long expEpoch = extraerExpiracionOValorPorDefecto(token);
        String sql = "INSERT IGNORE INTO tokens_revocados (token_hash, fecha_revocacion, fecha_expiracion) VALUES (?, NOW(), ?)";
        try (PreparedStatement statement = conexion.prepareStatement(sql)) {
            statement.setString(1, tokenHash);
            statement.setTimestamp(2, Timestamp.from(Instant.ofEpochSecond(expEpoch)));
            statement.executeUpdate();
        }
    }

    private long extraerExpiracionOValorPorDefecto(String token) {
        long fallbackExp = Instant.now().plusSeconds(expiracionMinutos * 60).getEpochSecond();
        String[] partes = token.split("\\.");
        if (partes.length != 3) {
            return fallbackExp;
        }
        String payloadJson = new String(Base64.getUrlDecoder().decode(partes[1]), StandardCharsets.UTF_8);
        JsonObject claims = JsonParser.parseString(payloadJson).getAsJsonObject();
        if (claims.has("exp") && !claims.get("exp").isJsonNull()) {
            return claims.get("exp").getAsLong();
        }
        return fallbackExp;
    }

    private boolean esHeaderValido(String headerBase64) {
        String headerJson = new String(Base64.getUrlDecoder().decode(headerBase64), StandardCharsets.UTF_8);
        JsonObject header = JsonParser.parseString(headerJson).getAsJsonObject();
        if (!header.has("alg") || header.get("alg").isJsonNull()) {
            return false;
        }
        String algoritmo = header.get("alg").getAsString();
        if (!ALG_PERMITIDO.equals(algoritmo)) {
            System.out.println("[JWT] Rechazado: algoritmo no permitido (" + algoritmo + ").");
            return false;
        }
        if (header.has("typ") && !header.get("typ").isJsonNull()) {
            return TYP_PERMITIDO.equals(header.get("typ").getAsString());
        }
        return true;
    }

    private JsonObject parsearYValidarClaims(String payloadBase64) {
        String payloadJson = new String(Base64.getUrlDecoder().decode(payloadBase64), StandardCharsets.UTF_8);
        JsonObject claims = JsonParser.parseString(payloadJson).getAsJsonObject();
        if (!tieneClaimTexto(claims, "sub")
                || !tieneClaimTexto(claims, "role")
                || !tieneClaimTexto(claims, "jti")
                || !claims.has("uid") || claims.get("uid").isJsonNull()
                || !claims.has("exp") || claims.get("exp").isJsonNull()) {
            return null;
        }
        claims.get("uid").getAsInt();
        claims.get("exp").getAsLong();
        return claims;
    }

    private boolean tieneClaimTexto(JsonObject claims, String nombre) {
        return claims.has(nombre)
                && !claims.get(nombre).isJsonNull()
                && !claims.get(nombre).getAsString().trim().isEmpty();
    }

    private boolean estaRevocado(String token, Connection conexion) throws SQLException, GeneralSecurityException {
        String tokenHash = FirmaDigitalUtil.sha256Hex(token);
        String sql = "SELECT 1 FROM tokens_revocados WHERE token_hash = ? LIMIT 1";
        try (PreparedStatement statement = conexion.prepareStatement(sql)) {
            statement.setString(1, tokenHash);
            try (ResultSet resultados = statement.executeQuery()) {
                return resultados.next();
            }
        }
    }

    private String generarFirmaHmacBase64Url(String datos) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secretKey.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        byte[] hash = mac.doFinal(datos.getBytes(StandardCharsets.UTF_8));
        return Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
    }
}
