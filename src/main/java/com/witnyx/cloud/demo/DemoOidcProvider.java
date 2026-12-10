package com.witnyx.cloud.demo;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.jspecify.annotations.Nullable;

import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * The demo's OIDC provider (plan M9c, ruling M9c-2): the same checks as the test provider makes of the request
 * {@code SignIn} sends, with the per-start {@link DemoSignInCode} as the only gate. It is plain calls and answers; a
 * controller (a later task) turns them into pages and responses. It logs nothing about a request.
 *
 * <p>Requests and authorization codes last {@link #LIFETIME}, are used once, and together are capped at
 * {@link #MAX_PENDING}: {@link #begin} answers {@link Begin.Busy} when their sum is at the cap, and an approval turns
 * a request into a code, so the sum stays as it was. The ID token is RS256 with a key made at each start.
 */
public final class DemoOidcProvider {

    /** How long a request, and then its authorization code, lives. */
    public static final Duration LIFETIME = Duration.ofMinutes(3);

    /** The most requests and unredeemed codes together. */
    public static final int MAX_PENDING = 1000;

    /** How long an ID token is valid. */
    public static final Duration ID_TOKEN_LIFETIME = Duration.ofMinutes(5);

    /** The demo person's claims. */
    public static final String SUBJECT = "demo";
    public static final String EMAIL = "demo@example.com";
    public static final String NAME = "Demo person";

    private static final String SCOPE = "openid email";
    private static final int ID_BYTES = 32;

    /** The answer to a request to authorize. */
    public sealed interface Begin {
        /** The request is correct and waits for the code; {@code requestId} is all the form carries. */
        record Begun(String requestId) implements Begin {
        }

        /** The request is not what the sign-in sends; never redirect to its {@code redirect_uri}. */
        record Invalid() implements Begin {
        }

        /** There are too many requests and codes waiting. */
        record Busy() implements Begin {
        }
    }

    /** The answer to a submitted code. */
    public sealed interface Approval {
        /** The code was right: send the browser to {@code location}. */
        record Approved(URI location) implements Approval {
        }

        /** The code was wrong; the request is kept. */
        record WrongCode() implements Approval {
        }

        /** The request is unknown, used or older than {@link #LIFETIME}. */
        record Expired() implements Approval {
        }
    }

    /** The token endpoint's answer. */
    public record TokenAnswer(int status, String json) {
    }

    private record Pending(String state, String nonce, String challenge, Instant expiresAt) {
    }

    private record Grant(String nonce, String challenge, Instant expiresAt) {
    }

    private final String issuer;
    private final String clientId;
    private final byte[] clientSecret;
    private final URI redirectUri;
    private final DemoSignInCode code;
    private final Clock clock;
    private final SecureRandom random;
    private final RSAKey key;
    private final Map<String, Pending> requests = new LinkedHashMap<>();
    private final Map<String, Grant> codes = new LinkedHashMap<>();

    public DemoOidcProvider(String issuer, String clientId, String clientSecret, URI redirectUri, DemoSignInCode code,
                            Clock clock, SecureRandom random) {
        this.issuer = issuer;
        this.clientId = clientId;
        this.clientSecret = clientSecret.getBytes(StandardCharsets.UTF_8);
        this.redirectUri = redirectUri;
        this.code = code;
        this.clock = clock;
        this.random = random;
        try {
            this.key = new RSAKeyGenerator(2048).keyID("demo-key-" + UUID.randomUUID()).generate();
        } catch (JOSEException e) {
            throw new IllegalStateException("the demo provider's key could not be made", e);
        }
    }

    /** Checks an authorization request, as the sign-in sends it, and keeps it until its code is entered. */
    public synchronized Begin begin(Map<String, String> query) {
        if (!"code".equals(query.get("response_type")) || !clientId.equals(query.get("client_id"))
                || !redirectUri.toString().equals(query.get("redirect_uri"))
                || !Arrays.asList(query.getOrDefault("scope", "").split(" ")).contains("openid")) {
            return new Begin.Invalid();
        }
        String state = query.get("state");
        String nonce = query.get("nonce");
        String challenge = query.get("code_challenge");
        if (state == null || nonce == null || challenge == null
                || !"S256".equals(query.get("code_challenge_method"))) {
            return new Begin.Invalid();
        }
        prune();
        if (requests.size() + codes.size() >= MAX_PENDING) {
            return new Begin.Busy();
        }
        String requestId = newId();
        requests.put(requestId, new Pending(state, nonce, challenge, clock.instant().plus(LIFETIME)));
        return new Begin.Begun(requestId);
    }

    /**
     * Checks the code entered for a request. The right code uses the request up and answers where to send the
     * browser, built from the configured redirect address only; a wrong one keeps the request.
     */
    public synchronized Approval approve(String requestId, @Nullable String candidate) {
        prune();
        Pending pending = requests.get(requestId);
        if (pending == null) {
            return new Approval.Expired();
        }
        if (!code.matches(candidate)) {
            return new Approval.WrongCode();
        }
        requests.remove(requestId);
        String authorizationCode = newId();
        codes.put(authorizationCode, new Grant(pending.nonce(), pending.challenge(), clock.instant().plus(LIFETIME)));
        return new Approval.Approved(locationOf(authorizationCode, pending.state()));
    }

    /** The token endpoint: {@code client_secret_basic}, an unused code, the same redirect address and the verifier. */
    public synchronized TokenAnswer token(@Nullable String authorization, Map<String, String> form) {
        if (!clientAuthenticated(authorization)) {
            return new TokenAnswer(401, error("invalid_client"));
        }
        prune();
        String presented = form.get("code");
        Grant grant = presented == null ? null : codes.remove(presented);
        if (!"authorization_code".equals(form.get("grant_type")) || grant == null
                || !redirectUri.toString().equals(form.get("redirect_uri"))) {
            return new TokenAnswer(400, error("invalid_grant"));
        }
        String verifier = form.get("code_verifier");
        if (verifier == null || !MessageDigest.isEqual(s256(verifier).getBytes(StandardCharsets.US_ASCII),
                grant.challenge().getBytes(StandardCharsets.UTF_8))) {
            return new TokenAnswer(400, error("invalid_grant"));
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("access_token", newId());
        body.put("token_type", "Bearer");
        body.put("expires_in", ID_TOKEN_LIFETIME.toSeconds());
        body.put("scope", SCOPE);
        body.put("id_token", idToken(grant.nonce()));
        return new TokenAnswer(200, JSONObjectUtils.toJSONString(body));
    }

    /** The public key that signs the ID tokens, as a JWK set. */
    public String jwks() {
        return new JWKSet(key.toPublicJWK()).toString(true);
    }

    private void prune() {
        Instant now = clock.instant();
        requests.values().removeIf(pending -> !now.isBefore(pending.expiresAt()));
        codes.values().removeIf(grant -> !now.isBefore(grant.expiresAt()));
    }

    private String newId() {
        byte[] bytes = new byte[ID_BYTES];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private URI locationOf(String authorizationCode, String state) {
        String base = redirectUri.toString();
        return URI.create(base + (redirectUri.getRawQuery() == null ? "?" : "&") + "code=" + encode(authorizationCode)
                + "&state=" + encode(state));
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
    }

    private static String error(String name) {
        return "{\"error\":\"" + name + "\"}";
    }

    private String idToken(String nonce) {
        // The system clock, not the injected one: Spring Security checks iat and exp against it (amendment A8).
        Instant now = Instant.now();
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(issuer)
                .subject(SUBJECT)
                .audience(clientId)
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plus(ID_TOKEN_LIFETIME)))
                .claim("nonce", nonce)
                .claim("email", EMAIL)
                .claim("email_verified", true)
                .claim("name", NAME)
                .build();
        try {
            SignedJWT token = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.getKeyID())
                    .type(JOSEObjectType.JWT).build(), claims);
            token.sign(new RSASSASigner(key));
            return token.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException("the demo provider could not sign an ID token", e);
        }
    }

    /** True for {@code Basic} with this client's id and secret, each form-encoded first as RFC 6749 says. */
    private boolean clientAuthenticated(@Nullable String authorization) {
        if (authorization == null || !authorization.startsWith("Basic ")) {
            return false;
        }
        String pair;
        try {
            pair = new String(Base64.getDecoder().decode(authorization.substring("Basic ".length())),
                    StandardCharsets.UTF_8);
        } catch (IllegalArgumentException notBase64) {
            return false;
        }
        int colon = pair.indexOf(':');
        if (colon <= 0) {
            return false;
        }
        try {
            boolean idRight = MessageDigest.isEqual(
                    URLDecoder.decode(pair.substring(0, colon), StandardCharsets.UTF_8).getBytes(StandardCharsets.UTF_8),
                    clientId.getBytes(StandardCharsets.UTF_8));
            boolean secretRight = MessageDigest.isEqual(
                    URLDecoder.decode(pair.substring(colon + 1), StandardCharsets.UTF_8).getBytes(StandardCharsets.UTF_8),
                    clientSecret);
            return idRight & secretRight;
        } catch (IllegalArgumentException badEscape) {
            return false;
        }
    }

    /** {@code BASE64URL(SHA-256(verifier))}, the S256 challenge of RFC 7636. */
    private static String s256(String verifier) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
