package com.witnyx.cloud.demo;

import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.witnyx.cloud.demo.DemoOidcProvider.Approval;
import com.witnyx.cloud.demo.DemoOidcProvider.Begin;
import com.witnyx.cloud.demo.DemoOidcProvider.TokenAnswer;
import com.witnyx.cloud.testing.MutableClock;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import tools.jackson.databind.json.JsonMapper;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** The demo's OIDC provider (plan M9c, ruling M9c-2), without a server: it is plain calls and answers. */
class DemoProviderTest {

    private static final String ISSUER = "http://127.0.0.1:8080/demo/oidc";
    private static final String CLIENT_ID = "witnyx-demo";
    private static final String CLIENT_SECRET = "witnyx-demo-client";
    private static final URI REDIRECT = URI.create("http://127.0.0.1:8080/login/oauth2/code/oidc");
    private static final String VERIFIER = "a-code-verifier-of-more-than-forty-three-characters-0123456789";
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private MutableClock clock;
    private DemoSignInCode code;
    private DemoOidcProvider provider;

    @BeforeEach
    void setUp() {
        clock = new MutableClock(Instant.parse("2026-12-05T10:00:00Z"));
        SecureRandom random = new SecureRandom();
        code = DemoSignInCode.random(random);
        provider = new DemoOidcProvider(ISSUER, CLIENT_ID, CLIENT_SECRET, REDIRECT, code, clock, random);
    }

    private static String challenge() {
        try {
            return Base64.getUrlEncoder().withoutPadding().encodeToString(
                    MessageDigest.getInstance("SHA-256").digest(VERIFIER.getBytes(StandardCharsets.US_ASCII)));
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static Map<String, String> validQuery() {
        Map<String, String> query = new LinkedHashMap<>();
        query.put("response_type", "code");
        query.put("client_id", CLIENT_ID);
        query.put("redirect_uri", REDIRECT.toString());
        query.put("scope", "openid email");
        query.put("state", "a state/with+odd chars&=");
        query.put("nonce", "a-nonce");
        query.put("code_challenge", challenge());
        query.put("code_challenge_method", "S256");
        return query;
    }

    private String begin() {
        return ((Begin.Begun) provider.begin(validQuery())).requestId();
    }

    private static Map<String, String> queryOf(URI location) {
        Map<String, String> pairs = new LinkedHashMap<>();
        for (String pair : location.getRawQuery().split("&")) {
            int equals = pair.indexOf('=');
            pairs.put(URLDecoder.decode(pair.substring(0, equals), StandardCharsets.UTF_8),
                    URLDecoder.decode(pair.substring(equals + 1), StandardCharsets.UTF_8));
        }
        return pairs;
    }

    /** A full approval: the authorization code the browser would bring to the token endpoint. */
    private String authorizationCode() {
        Approval approval = provider.approve(begin(), code.value());
        return queryOf(((Approval.Approved) approval).location()).get("code");
    }

    private static String basic(String id, String secret) {
        return "Basic " + Base64.getEncoder().encodeToString((id + ":" + secret).getBytes(StandardCharsets.UTF_8));
    }

    private static Map<String, String> tokenForm(String authorizationCode) {
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", "authorization_code");
        form.put("code", authorizationCode);
        form.put("redirect_uri", REDIRECT.toString());
        form.put("code_verifier", VERIFIER);
        return form;
    }

    private String exchange(String authorizationCode) {
        TokenAnswer answer = provider.token(basic(CLIENT_ID, CLIENT_SECRET), tokenForm(authorizationCode));
        assertThat(answer.status()).isEqualTo(200);
        return JSON.readTree(answer.json()).get("id_token").asString();
    }

    @Test
    void aValidRequestThenTheRightCodeRedirectsWithCodeAndState() {
        String requestId = begin();

        Approval approval = provider.approve(requestId, code.value());

        URI location = ((Approval.Approved) approval).location();
        assertThat(location.toString()).startsWith(REDIRECT + "?");
        assertThat(location.getScheme()).isEqualTo("http");
        assertThat(location.getAuthority()).isEqualTo("127.0.0.1:8080");
        assertThat(location.getPath()).isEqualTo("/login/oauth2/code/oidc");
        Map<String, String> query = queryOf(location);
        assertThat(query).containsOnlyKeys("code", "state");
        assertThat(query.get("state")).isEqualTo("a state/with+odd chars&=");
        assertThat(query.get("code")).isNotBlank();
    }

    @Test
    void theRightCodeIsAcceptedWithSpacesAndCapitals() {
        String requestId = begin();

        assertThat(provider.approve(requestId, " " + code.value().toUpperCase() + " "))
                .isInstanceOf(Approval.Approved.class);
    }

    @Test
    void aWrongCodeKeepsTheRequest() {
        String requestId = begin();

        assertThat(provider.approve(requestId, "not the code")).isInstanceOf(Approval.WrongCode.class);
        assertThat(provider.approve(requestId, null)).isInstanceOf(Approval.WrongCode.class);
        assertThat(provider.approve(requestId, code.value())).isInstanceOf(Approval.Approved.class);
    }

    @Test
    void aRequestIsUsedOnce() {
        String requestId = begin();
        provider.approve(requestId, code.value());

        assertThat(provider.approve(requestId, code.value())).isInstanceOf(Approval.Expired.class);
    }

    @Test
    void anUnknownRequestHasExpired() {
        assertThat(provider.approve("never-made", code.value())).isInstanceOf(Approval.Expired.class);
        assertThat(provider.approve("", code.value())).isInstanceOf(Approval.Expired.class);
    }

    @Test
    void aRequestOlderThanThreeMinutesHasExpired() {
        String requestId = begin();
        clock.advance(Duration.ofMinutes(3).plusSeconds(1));

        assertThat(provider.approve(requestId, code.value())).isInstanceOf(Approval.Expired.class);
    }

    @Test
    void aRequestJustUnderThreeMinutesStillWorks() {
        String requestId = begin();
        clock.advance(Duration.ofMinutes(3).minusSeconds(1));

        assertThat(provider.approve(requestId, code.value())).isInstanceOf(Approval.Approved.class);
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource({
            "no state, state,",
            "no nonce, nonce,",
            "no challenge, code_challenge,",
            "plain challenges, code_challenge_method, plain",
            "another client, client_id, another-client",
            "another redirect, redirect_uri, http://127.0.0.1:8080/elsewhere",
            "the redirect with a suffix, redirect_uri, http://127.0.0.1:8080/login/oauth2/code/oidc/x",
            "an implicit flow, response_type, token",
            "no openid scope, scope, email"
    })
    void aBadRequestIsInvalid(String why, String name, String value) {
        Map<String, String> query = validQuery();
        if (value == null) {
            query.remove(name);
        } else {
            query.put(name, value);
        }

        assertThat(provider.begin(query)).as(why).isInstanceOf(Begin.Invalid.class);
    }

    @Test
    void theThousandAndFirstPendingRequestIsBusy() {
        for (int i = 0; i < DemoOidcProvider.MAX_PENDING; i++) {
            assertThat(provider.begin(validQuery())).isInstanceOf(Begin.Begun.class);
        }

        assertThat(provider.begin(validQuery())).isInstanceOf(Begin.Busy.class);

        clock.advance(Duration.ofMinutes(3).plusSeconds(1));
        assertThat(provider.begin(validQuery())).isInstanceOf(Begin.Begun.class);
    }

    @Test
    void pendingRequestsAndUnredeemedCodesShareTheOneCap() {
        String first = begin();
        for (int i = 1; i < DemoOidcProvider.MAX_PENDING; i++) {
            provider.begin(validQuery());
        }
        // Approving moves a request to a code: the sum stays at the cap.
        assertThat(provider.approve(first, code.value())).isInstanceOf(Approval.Approved.class);

        assertThat(provider.begin(validQuery())).isInstanceOf(Begin.Busy.class);
    }

    @Test
    void anInvalidRequestIsNotCountedAgainstTheCap() {
        Map<String, String> bad = validQuery();
        bad.remove("state");
        for (int i = 0; i < DemoOidcProvider.MAX_PENDING + 5; i++) {
            provider.begin(bad);
        }

        assertThat(provider.begin(validQuery())).isInstanceOf(Begin.Begun.class);
    }

    @Test
    void theTokenNeedsTheSecretTheVerifierTheRedirectAndAnUnusedCode() {
        String basicRight = basic(CLIENT_ID, CLIENT_SECRET);

        // the secret: missing, wrong, another client, not Basic, not base64
        String a = authorizationCode();
        assertInvalid(provider.token(null, tokenForm(a)), 401, "invalid_client");
        assertInvalid(provider.token(basic(CLIENT_ID, "wrong"), tokenForm(a)), 401, "invalid_client");
        assertInvalid(provider.token(basic("other", CLIENT_SECRET), tokenForm(a)), 401, "invalid_client");
        assertInvalid(provider.token("Bearer abc", tokenForm(a)), 401, "invalid_client");
        assertInvalid(provider.token("Basic ***", tokenForm(a)), 401, "invalid_client");
        // a refused client leaves the code unused
        assertThat(provider.token(basicRight, tokenForm(a)).status()).isEqualTo(200);

        // the verifier
        String b = authorizationCode();
        Map<String, String> noVerifier = tokenForm(b);
        noVerifier.remove("code_verifier");
        assertInvalid(provider.token(basicRight, noVerifier), 400, "invalid_grant");
        String c = authorizationCode();
        Map<String, String> wrongVerifier = tokenForm(c);
        wrongVerifier.put("code_verifier", VERIFIER + "x");
        assertInvalid(provider.token(basicRight, wrongVerifier), 400, "invalid_grant");

        // the redirect
        String d = authorizationCode();
        Map<String, String> wrongRedirect = tokenForm(d);
        wrongRedirect.put("redirect_uri", "http://127.0.0.1:8080/elsewhere");
        assertInvalid(provider.token(basicRight, wrongRedirect), 400, "invalid_grant");
        String e = authorizationCode();
        Map<String, String> noRedirect = tokenForm(e);
        noRedirect.remove("redirect_uri");
        assertInvalid(provider.token(basicRight, noRedirect), 400, "invalid_grant");

        // the code: unknown, missing, wrong grant type
        assertInvalid(provider.token(basicRight, tokenForm("unknown")), 400, "invalid_grant");
        Map<String, String> noCode = tokenForm("x");
        noCode.remove("code");
        assertInvalid(provider.token(basicRight, noCode), 400, "invalid_grant");
        Map<String, String> otherGrant = tokenForm(authorizationCode());
        otherGrant.put("grant_type", "password");
        assertInvalid(provider.token(basicRight, otherGrant), 400, "invalid_grant");
    }

    @Test
    void aCodeUsedTwiceIsInvalidGrantTheSecondTime() {
        String authorizationCode = authorizationCode();
        String basicRight = basic(CLIENT_ID, CLIENT_SECRET);

        assertThat(provider.token(basicRight, tokenForm(authorizationCode)).status()).isEqualTo(200);
        assertInvalid(provider.token(basicRight, tokenForm(authorizationCode)), 400, "invalid_grant");
    }

    @Test
    void anAuthorizationCodeOlderThanThreeMinutesIsInvalidGrant() {
        String authorizationCode = authorizationCode();
        clock.advance(Duration.ofMinutes(3).plusSeconds(1));

        assertInvalid(provider.token(basic(CLIENT_ID, CLIENT_SECRET), tokenForm(authorizationCode)), 400,
                "invalid_grant");
    }

    @Test
    void theTokenAnswerHoldsAnAccessTokenAndTheIdToken() {
        TokenAnswer answer = provider.token(basic(CLIENT_ID, CLIENT_SECRET), tokenForm(authorizationCode()));

        assertThat(answer.status()).isEqualTo(200);
        var body = JSON.readTree(answer.json());
        assertThat(body.get("token_type").asString()).isEqualTo("Bearer");
        assertThat(body.get("access_token").asString()).isNotBlank();
        assertThat(body.get("id_token").asString()).isNotBlank();
        assertThat(body.get("expires_in").asInt()).isEqualTo(300);
    }

    @Test
    void theIdTokenCarriesTheDemoPerson() throws Exception {
        SignedJWT token = SignedJWT.parse(exchange(authorizationCode()));

        JWKSet keys = JWKSet.parse(provider.jwks());
        assertThat(keys.getKeys()).hasSize(1);
        RSAKey key = (RSAKey) keys.getKeys().get(0);
        assertThat(key.isPrivate()).isFalse();
        assertThat(token.getHeader().getAlgorithm().getName()).isEqualTo("RS256");
        assertThat(token.getHeader().getKeyID()).isEqualTo(key.getKeyID());
        assertThat(token.verify(new RSASSAVerifier(key))).isTrue();

        JWTClaimsSet claims = token.getJWTClaimsSet();
        assertThat(claims.getIssuer()).isEqualTo(ISSUER);
        assertThat(claims.getAudience()).containsExactly(CLIENT_ID);
        assertThat(claims.getSubject()).isEqualTo("demo").isEqualTo(DemoOidcProvider.SUBJECT);
        assertThat(claims.getStringClaim("email")).isEqualTo("demo@example.com");
        assertThat(claims.getBooleanClaim("email_verified")).isTrue();
        assertThat(claims.getStringClaim("name")).isEqualTo("Demo person");
        assertThat(claims.getStringClaim("nonce")).isEqualTo("a-nonce");
        assertThat(claims.getIssueTime().toInstant()).isBetween(Instant.now().minusSeconds(10), Instant.now().plusSeconds(10));
        assertThat(claims.getExpirationTime().getTime() - claims.getIssueTime().getTime()).isEqualTo(300_000L);
    }

    @Test
    void theIdTokenNonceIsTheOneOfTheApprovedRequest() throws Exception {
        Map<String, String> query = validQuery();
        query.put("nonce", "the-second-nonce");
        String requestId = ((Begin.Begun) provider.begin(query)).requestId();
        String authorizationCode = queryOf(((Approval.Approved) provider.approve(requestId, code.value())).location())
                .get("code");

        SignedJWT token = SignedJWT.parse(exchange(authorizationCode));

        assertThat(token.getJWTClaimsSet().getStringClaim("nonce")).isEqualTo("the-second-nonce");
    }

    @Test
    void theRequestIdsAndTheCodesAreNotGuessable() {
        String one = begin();
        String two = begin();

        assertThat(one).isNotEqualTo(two).hasSizeGreaterThanOrEqualTo(40);
    }

    private static void assertInvalid(TokenAnswer answer, int status, String error) {
        assertThat(answer.status()).isEqualTo(status);
        assertThat(answer.json()).isEqualTo("{\"error\":\"" + error + "\"}");
    }
}
