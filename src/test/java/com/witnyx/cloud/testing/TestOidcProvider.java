package com.witnyx.cloud.testing;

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
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.jspecify.annotations.Nullable;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * An OIDC provider in this JVM, for the web app's tests (plan C5A, interface 3 and amendments A5, A7 and A8). It is
 * a JDK HTTP server on a loopback port, started once per JVM ({@link #shared()}), with four endpoints:
 * <ul>
 *   <li>{@code /authorize} approves at once the person of the last {@link #signInAs} and sends the browser back
 *       with a code. It requires {@code response_type=code}, this client's id, a redirect address that
 *       {@link #springProperties} registered, exactly; a state, a nonce and a PKCE challenge with {@code S256}.</li>
 *   <li>{@code /token} exchanges the code once: it requires {@code client_secret_basic} with this client's secret,
 *       the redirect address of the authorization and the PKCE verifier of its challenge. It answers an access
 *       token and an ID token signed RS256.</li>
 *   <li>{@code /jwks} answers the public key.</li>
 *   <li>{@code /userinfo} answers the person's claims for the access token.</li>
 * </ul>
 * The ID token's {@code iat} and {@code exp} come from the system clock (amendment A8): Spring Security checks them
 * against it. A {@link Mode} makes the next tokens wrong in one way, moves the email address to UserInfo, or makes
 * one of the three calls the application makes hang (plan C5B1, ruling 8): a hung answer waits until
 * {@link #releaseHangs()}, or a minute at most. {@link #springProperties} sets a UserInfo address that a test class
 * may blank through {@link #USER_INFO_URI_SETTING}, for a sign-in from the ID token alone.
 */
public final class TestOidcProvider {

    /** This application's client id at the provider. */
    public static final String CLIENT_ID = "witnyx-test";

    /** This application's client secret at the provider; tests only. */
    public static final String CLIENT_SECRET = "test-oidc-provider-secret-at-least-256-bits";

    /**
     * The test setting that {@link #springProperties}'s UserInfo address reads first: a test class that sets it to
     * an empty value signs in with no UserInfo address (amendment A7). Spring calls a subclass's
     * {@code @DynamicPropertySource} before its superclass's, and the later value of a name wins, so a test class
     * cannot replace {@code witnyx.web.oidc.user-info-uri} itself.
     */
    public static final String USER_INFO_URI_SETTING = "witnyx.test.user-info-uri";

    /** The scopes the token answer grants. */
    private static final String SCOPE = "openid email";

    private static final Duration LIFETIME = Duration.ofMinutes(5);

    /** The longest a hung answer waits for {@link #releaseHangs()}. */
    private static final Duration HANG_LIMIT = Duration.ofMinutes(1);

    /** How the next tokens differ from a correct sign-in. */
    public enum Mode {
        /** Everything as it should be. */
        NORMAL,
        /** The ID token names another issuer. */
        WRONG_ISSUER,
        /** The ID token is for another client. */
        WRONG_AUDIENCE,
        /** The ID token's nonce is not the authorization request's. */
        WRONG_NONCE,
        /** The ID token expired ten minutes ago. */
        EXPIRED,
        /** The ID token is signed RS256 with another key, under the key id of the published one. */
        WRONG_KEY,
        /** The ID token is signed HS256 with the client secret as the key, which anyone with the secret can do. */
        HS256_WITH_CLIENT_SECRET,
        /** The ID token is not signed at all: {@code alg} is {@code none}. */
        ALG_NONE,
        /** The ID token has no email claims; UserInfo has them (amendment A7). */
        EMAIL_ONLY_IN_USER_INFO,
        /** UserInfo answers for another subject than the ID token's. */
        USER_INFO_OTHER_SUBJECT,
        /** The ID token's {@code typ} header is {@code at+jwt}, an access token's (plan C5B1, amendment A12). */
        WRONG_TYPE,
        /** The token request gets no answer. */
        HANG_TOKEN,
        /** The token request is answered, and the next request for the keys gets no answer. */
        HANG_JWKS,
        /** UserInfo gets no answer. */
        HANG_USER_INFO
    }

    private static @Nullable TestOidcProvider shared;

    private final HttpServer server;
    private final URI issuer;
    private final RSAKey key;
    private final RSAKey otherKey;
    private final Set<String> redirectUris = ConcurrentHashMap.newKeySet();
    private final Map<String, Grant> codes = new ConcurrentHashMap<>();
    private final Map<String, Person> accessTokens = new ConcurrentHashMap<>();
    private volatile @Nullable Person next;
    private volatile Map<String, String> lastAuthorization = Map.of();
    private final AtomicBoolean hangNextKeys = new AtomicBoolean();
    private volatile CountDownLatch hangs = new CountDownLatch(1);

    /** The person the next authorization approves, and how their tokens come out. */
    private record Person(String subject, @Nullable String email, boolean emailVerified, String name, Mode mode) {
    }

    /** An approved authorization, until its code is exchanged. */
    private record Grant(Person person, String redirectUri, String nonce, String challenge) {
    }

    private TestOidcProvider() throws IOException, JOSEException {
        key = new RSAKeyGenerator(2048).keyID("test-key-" + UUID.randomUUID()).generate();
        otherKey = new RSAKeyGenerator(2048).keyID(key.getKeyID()).generate();
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        issuer = URI.create("http://localhost:" + server.getAddress().getPort());
        server.createContext("/authorize", exchange -> answer(exchange, this::authorize));
        server.createContext("/token", exchange -> answer(exchange, this::token));
        server.createContext("/jwks", exchange -> answer(exchange, this::keys));
        server.createContext("/userinfo", exchange -> answer(exchange, this::userInfo));
        server.start();
    }

    /** The one provider of this JVM, started on first use and never stopped. */
    public static synchronized TestOidcProvider shared() {
        if (shared == null) {
            try {
                shared = new TestOidcProvider();
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            } catch (JOSEException e) {
                throw new IllegalStateException("the test provider's key could not be made", e);
            }
        }
        return shared;
    }

    /** The provider's issuer, {@code http://localhost:<port>}: the ID tokens name it as {@code iss}. */
    public URI issuer() {
        return issuer;
    }

    /**
     * The person the next authorizations approve, with correct tokens.
     *
     * @param subject       the account's subject
     * @param email         its email address, or null for none
     * @param emailVerified the {@code email_verified} claim, written only with an email address
     * @param name          the {@code name} claim; the application must never keep or log it
     */
    public void signInAs(String subject, @Nullable String email, boolean emailVerified, String name) {
        signInAs(subject, email, emailVerified, name, Mode.NORMAL);
    }

    /** As {@link #signInAs(String, String, boolean, String)}, with tokens that differ as {@code mode} says. */
    public void signInAs(String subject, @Nullable String email, boolean emailVerified, String name, Mode mode) {
        next = new Person(subject, email, emailVerified, name, mode);
    }

    /** The query parameters of the last authorization request this provider received, by name. */
    public Map<String, String> lastAuthorization() {
        return lastAuthorization;
    }

    /**
     * Lets every answer held by a hang mode go on, and the next hang wait again. The application has given up on
     * them by then; their answers go nowhere.
     */
    public void releaseHangs() {
        CountDownLatch released = hangs;
        hangs = new CountDownLatch(1);
        hangNextKeys.set(false);
        released.countDown();
    }

    /**
     * Every {@code witnyx.web.*} setting the sign-in needs for this provider, with the web on, for an
     * application at {@code baseUrl}; and registers {@code <baseUrl>/login/oauth2/code/oidc} as a redirect address.
     * The web app's location and the exports switch are the test's own. The UserInfo address is
     * {@link #USER_INFO_URI_SETTING} when that is set, and the provider's otherwise.
     */
    public Map<String, String> springProperties(URI baseUrl) {
        String base = baseUrl.toString().replaceAll("/+$", "");
        redirectUris.add(base + "/login/oauth2/code/oidc");
        Map<String, String> properties = new LinkedHashMap<>();
        properties.put("witnyx.web.enabled", "true");
        properties.put("witnyx.web.base-url", base);
        properties.put("witnyx.web.oidc.issuer", issuer.toString());
        properties.put("witnyx.web.oidc.authorization-uri", issuer + "/authorize");
        properties.put("witnyx.web.oidc.token-uri", issuer + "/token");
        properties.put("witnyx.web.oidc.jwk-set-uri", issuer + "/jwks");
        properties.put("witnyx.web.oidc.user-info-uri",
                "${" + USER_INFO_URI_SETTING + ":" + issuer + "/userinfo}");
        properties.put("witnyx.web.oidc.client-id", CLIENT_ID);
        properties.put("witnyx.web.oidc.client-secret", CLIENT_SECRET);
        return properties;
    }

    /** An answer of one endpoint: status, content type and body. */
    private record Answer(int status, String contentType, String body, @Nullable String location) {

        static Answer json(Map<String, ?> body) {
            return new Answer(200, "application/json", JSONObjectUtils.toJSONString(body), null);
        }

        static Answer refused(int status, String why) {
            return new Answer(status, "text/plain; charset=utf-8", why, null);
        }

        static Answer redirect(String location) {
            return new Answer(302, "text/plain; charset=utf-8", "", location);
        }
    }

    private interface Endpoint {
        Answer handle(HttpExchange exchange) throws Exception;
    }

    private static void answer(HttpExchange exchange, Endpoint endpoint) throws IOException {
        Answer answer;
        try {
            answer = endpoint.handle(exchange);
        } catch (Exception e) {
            answer = Answer.refused(500, "test provider failure: " + e);
        }
        byte[] body = answer.body().getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", answer.contentType());
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        if (answer.location() != null) {
            exchange.getResponseHeaders().set("Location", answer.location());
        }
        try {
            exchange.sendResponseHeaders(answer.status(), body.length == 0 ? -1 : body.length);
            if (body.length > 0) {
                exchange.getResponseBody().write(body);
            }
        } catch (IOException clientGone) {
            // the application gave up on a hung answer and closed the connection
        }
        exchange.close();
    }

    /** Holds the answer until {@link #releaseHangs()}, or {@link #HANG_LIMIT} at most. */
    private void hang() throws InterruptedException {
        hangs.await(HANG_LIMIT.toMillis(), TimeUnit.MILLISECONDS);
    }

    private Answer authorize(HttpExchange exchange) {
        Map<String, String> query = form(exchange.getRequestURI().getRawQuery());
        lastAuthorization = Map.copyOf(query);
        Person person = next;
        String redirectUri = query.get("redirect_uri");
        if (person == null) {
            return Answer.refused(400, "signInAs was not called");
        }
        if (!"code".equals(query.get("response_type")) || !CLIENT_ID.equals(query.get("client_id"))) {
            return Answer.refused(400, "response_type must be code, for client " + CLIENT_ID);
        }
        if (redirectUri == null || !redirectUris.contains(redirectUri)) {
            return Answer.refused(400, "redirect_uri is not registered");
        }
        if (!List.of(query.getOrDefault("scope", "").split(" ")).contains("openid")) {
            return Answer.refused(400, "scope must hold openid");
        }
        String state = query.get("state");
        String nonce = query.get("nonce");
        String challenge = query.get("code_challenge");
        if (state == null || nonce == null || challenge == null || !"S256".equals(query.get("code_challenge_method"))) {
            return Answer.refused(400, "state, nonce and an S256 code_challenge are required");
        }
        String code = UUID.randomUUID().toString();
        codes.put(code, new Grant(person, redirectUri, nonce, challenge));
        return Answer.redirect(redirectUri + "?code=" + code + "&state=" + URLEncoder.encode(state,
                StandardCharsets.UTF_8));
    }

    private Answer token(HttpExchange exchange) throws IOException, JOSEException, InterruptedException {
        if (!"POST".equals(exchange.getRequestMethod())) {
            return Answer.refused(405, "POST only");
        }
        if (!clientAuthenticated(exchange.getRequestHeaders().getFirst("Authorization"))) {
            return Answer.refused(401, "client_secret_basic with this client's secret is required");
        }
        Map<String, String> form = form(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
        Grant grant = form.get("code") == null ? null : codes.remove(form.get("code"));
        if (!"authorization_code".equals(form.get("grant_type")) || grant == null) {
            return Answer.refused(400, "an unused authorization code is required");
        }
        if (!grant.redirectUri().equals(form.get("redirect_uri"))) {
            return Answer.refused(400, "redirect_uri differs from the authorization's");
        }
        String verifier = form.get("code_verifier");
        if (verifier == null || !s256(verifier).equals(grant.challenge())) {
            return Answer.refused(400, "the PKCE code_verifier does not match the challenge");
        }
        if (grant.person().mode() == Mode.HANG_TOKEN) {
            hang();
            return Answer.refused(503, "the token request hung");
        }
        hangNextKeys.set(grant.person().mode() == Mode.HANG_JWKS);
        String accessToken = UUID.randomUUID().toString();
        accessTokens.put(accessToken, grant.person());
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("access_token", accessToken);
        body.put("token_type", "Bearer");
        body.put("expires_in", LIFETIME.toSeconds());
        body.put("scope", SCOPE);
        body.put("id_token", idToken(grant));
        return Answer.json(body);
    }

    private Answer keys(HttpExchange exchange) throws InterruptedException {
        if (hangNextKeys.getAndSet(false)) {
            hang();
            return Answer.refused(503, "the keys hung");
        }
        return new Answer(200, "application/json", new JWKSet(key.toPublicJWK()).toString(true), null);
    }

    private Answer userInfo(HttpExchange exchange) throws InterruptedException {
        String authorization = exchange.getRequestHeaders().getFirst("Authorization");
        Person person = authorization == null || !authorization.startsWith("Bearer ") ? null
                : accessTokens.get(authorization.substring("Bearer ".length()));
        if (person == null) {
            return Answer.refused(401, "a bearer access token is required");
        }
        if (person.mode() == Mode.HANG_USER_INFO) {
            hang();
            return Answer.refused(503, "UserInfo hung");
        }
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("sub", person.mode() == Mode.USER_INFO_OTHER_SUBJECT
                ? person.subject() + "-other" : person.subject());
        if (person.email() != null) {
            claims.put("email", person.email());
            claims.put("email_verified", person.emailVerified());
        }
        claims.put("name", person.name());
        return Answer.json(claims);
    }

    private String idToken(Grant grant) throws JOSEException {
        Person person = grant.person();
        Instant now = Instant.now();
        Instant issuedAt = person.mode() == Mode.EXPIRED ? now.minus(Duration.ofMinutes(20)) : now;
        Instant expiresAt = person.mode() == Mode.EXPIRED ? now.minus(Duration.ofMinutes(10)) : now.plus(LIFETIME);
        JWTClaimsSet.Builder claims = new JWTClaimsSet.Builder()
                .issuer(person.mode() == Mode.WRONG_ISSUER ? issuer + "/other" : issuer.toString())
                .subject(person.subject())
                .audience(person.mode() == Mode.WRONG_AUDIENCE ? "another-client" : CLIENT_ID)
                .issueTime(Date.from(issuedAt))
                .expirationTime(Date.from(expiresAt))
                .claim("nonce", person.mode() == Mode.WRONG_NONCE ? "not-the-nonce" : grant.nonce())
                .claim("name", person.name());
        if (person.email() != null && person.mode() != Mode.EMAIL_ONLY_IN_USER_INFO) {
            claims.claim("email", person.email()).claim("email_verified", person.emailVerified());
        }
        return switch (person.mode()) {
            case HS256_WITH_CLIENT_SECRET -> signedWithTheClientSecret(claims.build());
            case ALG_NONE -> new PlainJWT(claims.build()).serialize();
            default -> {
                SignedJWT token = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.getKeyID())
                        .type(person.mode() == Mode.WRONG_TYPE ? new JOSEObjectType("at+jwt") : JOSEObjectType.JWT)
                        .build(), claims.build());
                token.sign(new RSASSASigner(person.mode() == Mode.WRONG_KEY ? otherKey : key));
                yield token.serialize();
            }
        };
    }

    /**
     * {@code claims} signed HS256 with the client secret as the key, by hand: the JOSE library refuses a key shorter
     * than 256 bits, and a provider's secret may be one.
     */
    private static String signedWithTheClientSecret(JWTClaimsSet claims) {
        String signingInput = new JWSHeader.Builder(JWSAlgorithm.HS256).type(JOSEObjectType.JWT).build()
                .toBase64URL() + "." + claims.toPayload().toBase64URL();
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(CLIENT_SECRET.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            return signingInput + "." + Base64.getUrlEncoder().withoutPadding()
                    .encodeToString(mac.doFinal(signingInput.getBytes(StandardCharsets.US_ASCII)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** True for {@code Basic} with this client's id and secret, each form-encoded first as RFC 6749 says. */
    private static boolean clientAuthenticated(@Nullable String authorization) {
        if (authorization == null || !authorization.startsWith("Basic ")) {
            return false;
        }
        String pair = new String(Base64.getDecoder().decode(authorization.substring("Basic ".length())),
                StandardCharsets.UTF_8);
        int colon = pair.indexOf(':');
        return colon > 0
                && CLIENT_ID.equals(URLDecoder.decode(pair.substring(0, colon), StandardCharsets.UTF_8))
                && CLIENT_SECRET.equals(URLDecoder.decode(pair.substring(colon + 1), StandardCharsets.UTF_8));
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

    /** The name-value pairs of a query or a form body, decoded; the first of a repeated name. */
    private static Map<String, String> form(@Nullable String encoded) {
        Map<String, String> pairs = new LinkedHashMap<>();
        if (encoded == null || encoded.isEmpty()) {
            return pairs;
        }
        for (String pair : encoded.split("&")) {
            int equals = pair.indexOf('=');
            String name = URLDecoder.decode(equals < 0 ? pair : pair.substring(0, equals), StandardCharsets.UTF_8);
            String value = equals < 0 ? "" : URLDecoder.decode(pair.substring(equals + 1), StandardCharsets.UTF_8);
            pairs.putIfAbsent(name, value);
        }
        return pairs;
    }
}
