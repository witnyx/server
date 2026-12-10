package com.witnyx.cloud.web;

import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.bind.PropertySourcesPlaceholdersResolver;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.env.PropertySource;
import org.springframework.core.io.ClassPathResource;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * {@code witnyx.web}: the switch, the provider's settings and the start-up check (plan C5A, ruling 7); the
 * provider's timeouts (plan C5B1, ruling 8 and amendment A24); a setting that fails its check turning the web off,
 * not the service (ruling 12); and the website's address (plan C5B2, ruling 12).
 */
@ExtendWith(OutputCaptureExtension.class)
class WebPropertiesTest {

    private static final String SECRET = "client-secret-6f1d0c";
    private static final WebProperties.Oidc OIDC = new WebProperties.Oidc("https://idp.example.com/realms/rl",
            URI.create("https://idp.example.com/auth"), URI.create("https://idp.example.com/token"),
            URI.create("https://idp.example.com/jwks"), null, "witnyx", SECRET, null, null);
    private static final WebProperties ON = new WebProperties(true, URI.create("https://app.example.com"), OIDC,
            false, URI.create("https://www.example.com"), null);
    private static final WebProperties.Oidc NONE = new WebProperties.Oidc("", null, null, null, null, "", "", null,
            null);

    @Test
    void theProductionDefaultsBindWithTheWebAndItsExportsOffNoSecretAndNoWebsite() throws IOException {
        WebProperties bound = bind("application.yml");

        assertThat(bound).isEqualTo(new WebProperties(false, null, NONE, false, null, null));
        bound.check();
    }

    @Test
    void theTestProfileKeepsTheWebOff() throws IOException {
        assertThat(bind("application-test.yml", "application.yml"))
                .isEqualTo(new WebProperties(false, null, NONE, false, null, null));
    }

    @Test
    void everyKeyBindsFromItsKebabCaseName() {
        WebProperties bound = bind(Map.ofEntries(
                Map.entry("witnyx.web.enabled", "true"),
                Map.entry("witnyx.web.base-url", "https://app.example.com"),
                Map.entry("witnyx.web.oidc.issuer", "https://idp.example.com/realms/rl"),
                Map.entry("witnyx.web.oidc.authorization-uri", "https://idp.example.com/auth"),
                Map.entry("witnyx.web.oidc.token-uri", "https://idp.example.com/token"),
                Map.entry("witnyx.web.oidc.jwk-set-uri", "https://idp.example.com/jwks"),
                Map.entry("witnyx.web.oidc.user-info-uri", "https://idp.example.com/userinfo"),
                Map.entry("witnyx.web.oidc.client-id", "witnyx"),
                Map.entry("witnyx.web.oidc.client-secret", SECRET),
                Map.entry("witnyx.web.oidc.connect-timeout", "3s"),
                Map.entry("witnyx.web.oidc.read-timeout", "20s"),
                Map.entry("witnyx.web.exports-enabled", "true"),
                Map.entry("witnyx.web.website-url", "https://www.example.com/")));

        assertThat(bound).isEqualTo(new WebProperties(true, URI.create("https://app.example.com"),
                new WebProperties.Oidc(OIDC.issuer(), OIDC.authorizationUri(), OIDC.tokenUri(), OIDC.jwkSetUri(),
                        URI.create("https://idp.example.com/userinfo"), OIDC.clientId(), SECRET,
                        Duration.ofSeconds(3), Duration.ofSeconds(20)), true, URI.create("https://www.example.com/"), null));
        bound.check();
    }

    /** Ruling 12 of plan C5B2: the website is optional, and an empty value is no website. */
    @Test
    void anEmptyWebsiteUrlIsNoWebsiteAndPassesTheCheck() {
        WebProperties bound = bind(Map.of("witnyx.web.enabled", "false", "witnyx.web.website-url", ""));
        WebProperties withoutWebsite = website(null).apply(ON);

        assertThat(bound.websiteUrl()).isNull();
        assertThat(withoutWebsite.websiteUrl()).isNull();
        withoutWebsite.check();
    }

    /** Amendment A24: the timeouts keep their defaults when not set, however the settings are made. */
    @Test
    void theTimeoutsAreFiveAndTenSecondsUnlessSet() throws IOException {
        WebProperties.Oidc defaults = new WebProperties.Oidc(null, null, null, null, null, null, null, null, null);

        for (WebProperties.Oidc oidc : List.of(defaults, new WebProperties(true, null, null, false, null, null).oidc(),
                bind(Map.of("witnyx.web.enabled", "true")).oidc(), bind("application.yml").oidc())) {
            assertThat(oidc.connectTimeout()).isEqualTo(Duration.ofSeconds(5))
                    .isEqualTo(WebProperties.Oidc.DEFAULT_CONNECT_TIMEOUT);
            assertThat(oidc.readTimeout()).isEqualTo(Duration.ofSeconds(10))
                    .isEqualTo(WebProperties.Oidc.DEFAULT_READ_TIMEOUT);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"PT1S", "PT2M", "PT30S"})
    void aTimeoutFromOneSecondToTwoMinutesPasses(String timeout) {
        Duration value = Duration.parse(timeout);

        oidc(o -> timeouts(o, value, value)).apply(ON).check();
    }

    @Test
    void withoutTheirKeysTheExportsAndTheUserInfoEndpointAreOff() {
        WebProperties bound = bind(Map.of("witnyx.web.enabled", "false"));

        assertThat(bound.exportsEnabled()).isFalse();
        assertThat(bound.oidc()).isEqualTo(NONE);
    }

    @Test
    void withTheWebOffNothingIsChecked() {
        new WebProperties(false, null, null, false, null, null).check();
        new WebProperties(false, URI.create("ftp://x"), new WebProperties.Oidc("not a url", URI.create("x"), null,
                null, URI.create("http://idp.example.com"), null, null, Duration.ZERO, Duration.ofDays(1)), true,
                URI.create("http://www.example.com/legal?x#y"), null).check();
        assertThat(new WebProperties(false, null, null, false, null, null).oidc()).isEqualTo(NONE);
    }

    @ParameterizedTest
    @ValueSource(strings = {"http://localhost:8080", "http://127.0.0.1:8080/", "http://[::1]:8080", "HTTP://LOCALHOST",
            "HTTPS://app.example.com:8443"})
    void plainHttpIsAllowedToALoopbackHostOnly(String address) {
        URI uri = URI.create(address);
        new WebProperties(true, uri, new WebProperties.Oidc(address + "/issuer", uri.resolve("/authorize"),
                uri.resolve("/token"), uri.resolve("/jwks"), uri.resolve("/userinfo"), "witnyx", SECRET, null,
                null), false, uri, null).check();
    }

    /** Each setting missing or not allowed in turn: the message names the setting and never quotes its value. */
    @ParameterizedTest
    @MethodSource("refusedSettings")
    void theCheckRefusesEachMissingOrPlainHttpSetting(UnaryOperator<WebProperties> change, String value,
                                                        String message) {
        WebProperties refused = change.apply(ON);

        assertThatThrownBy(refused::check)
                .isInstanceOf(IllegalStateException.class)
                .hasMessage(message)
                .satisfies(e -> {
                    if (!value.isEmpty()) {
                        assertThat(e.getMessage()).doesNotContain(value);
                    }
                    assertThat(e.getMessage()).doesNotContain(SECRET);
                });
    }

    static Stream<Arguments> refusedSettings() {
        String base = "witnyx.web.base-url must be an https URL (or http to a loopback host) with no path, "
                + "user info, query or fragment when witnyx.web.enabled is true";
        String issuer = "witnyx.web.oidc.issuer must be an https URL (or http to a loopback host) with no user "
                + "info, query or fragment when witnyx.web.enabled is true";
        String rule = " must be an https URL (or http to a loopback host) with no user info or fragment";
        String whenOn = " when witnyx.web.enabled is true";
        String authorization = "witnyx.web.oidc.authorization-uri" + rule + whenOn;
        String token = "witnyx.web.oidc.token-uri" + rule + whenOn;
        String jwks = "witnyx.web.oidc.jwk-set-uri" + rule + whenOn;
        String userInfo = "witnyx.web.oidc.user-info-uri, when set," + rule;
        String clientId = "witnyx.web.oidc.client-id must be set when witnyx.web.enabled is true";
        String secret = "witnyx.web.oidc.client-secret must be set, from WITNYX_OIDC_CLIENT_SECRET, when "
                + "witnyx.web.enabled is true";
        String connect = "witnyx.web.oidc.connect-timeout must be from 1 second to 2 minutes" + whenOn;
        String read = "witnyx.web.oidc.read-timeout must be from 1 second to 2 minutes" + whenOn;
        String website = "witnyx.web.website-url, when set, must be an https URL (or http to a loopback host) "
                + "with no path, user info, query or fragment";
        return Stream.of(
                refused("no base-url", baseUrl(null), "", base),
                refused("a plain http base-url", baseUrl("http://app.example.com"), "app.example.com", base),
                refused("a base-url with a path", baseUrl("https://app.example.com/web"), "/web", base),
                refused("a base-url with a query", baseUrl("https://app.example.com/?q=a1b2"), "a1b2", base),
                refused("a base-url with user info", baseUrl("https://u5er@app.example.com"), "u5er", base),
                refused("a base-url with a fragment", baseUrl("https://app.example.com/#f7a9"), "f7a9", base),
                refused("a relative base-url", baseUrl("app.example.com"), "app.example.com", base),
                refused("no issuer", oidc(o -> with(o, "", null, null, null, null)), "", issuer),
                refused("a blank issuer", oidc(o -> with(o, "  ", null, null, null, null)), "", issuer),
                refused("a plain http issuer", oidc(o -> with(o, "http://idp.example.com", null, null, null, null)),
                        "idp.example.com", issuer),
                refused("an issuer that is not a URL", oidc(o -> with(o, "https://idp exam\tple.com", null, null,
                        null, null)), "exam", issuer),
                refused("an issuer without a scheme", oidc(o -> with(o, "idp.example.com", null, null, null, null)),
                        "idp.example.com", issuer),
                refused("an issuer with a query", oidc(o -> with(o, "https://idp.example.com/?realm=r9x", null, null,
                        null, null)), "r9x", issuer),
                refused("no authorization-uri", oidc(o -> new WebProperties.Oidc(o.issuer(), null, o.tokenUri(),
                        o.jwkSetUri(), null, o.clientId(), o.clientSecret(), null, null)), "", authorization),
                refused("a plain http authorization-uri", oidc(o -> with(o, null, "http://idp.example.com/a3uth",
                        null, null, null)), "a3uth", authorization),
                refused("no token-uri", oidc(o -> new WebProperties.Oidc(o.issuer(), o.authorizationUri(), null,
                        o.jwkSetUri(), null, o.clientId(), o.clientSecret(), null, null)), "", token),
                refused("a plain http token-uri", oidc(o -> with(o, null, null, "http://idp.example.com/t0ken", null,
                        null)), "t0ken", token),
                refused("a token-uri with user info", oidc(o -> with(o, null, null,
                        "https://c1ient:pw@idp.example.com/token", null, null)), "c1ient", token),
                refused("no jwk-set-uri", oidc(o -> new WebProperties.Oidc(o.issuer(), o.authorizationUri(),
                        o.tokenUri(), null, null, o.clientId(), o.clientSecret(), null, null)), "", jwks),
                refused("a plain http jwk-set-uri", oidc(o -> with(o, null, null, null,
                        "http://idp.example.com/k3ys", null)), "k3ys", jwks),
                refused("a jwk-set-uri with a fragment", oidc(o -> with(o, null, null, null,
                        "https://idp.example.com/jwks#k9", null)), "k9", jwks),
                refused("a plain http user-info-uri", oidc(o -> with(o, null, null, null, null,
                        "http://idp.example.com/u5erinfo")), "u5erinfo", userInfo),
                refused("a relative user-info-uri", oidc(o -> with(o, null, null, null, null, "/u5erinfo")),
                        "u5erinfo", userInfo),
                refused("no client-id", oidc(o -> new WebProperties.Oidc(o.issuer(), o.authorizationUri(),
                        o.tokenUri(), o.jwkSetUri(), null, null, o.clientSecret(), null, null)), "", clientId),
                refused("a blank client-id", oidc(o -> new WebProperties.Oidc(o.issuer(), o.authorizationUri(),
                        o.tokenUri(), o.jwkSetUri(), null, " ", o.clientSecret(), null, null)), "", clientId),
                refused("no client-secret", oidc(o -> new WebProperties.Oidc(o.issuer(), o.authorizationUri(),
                        o.tokenUri(), o.jwkSetUri(), null, o.clientId(), null, null, null)), "", secret),
                refused("a blank client-secret", oidc(o -> new WebProperties.Oidc(o.issuer(), o.authorizationUri(),
                        o.tokenUri(), o.jwkSetUri(), null, o.clientId(), "   ", null, null)), "", secret),
                refused("a connect-timeout of zero", oidc(o -> timeouts(o, Duration.ZERO, null)), "PT0S", connect),
                refused("a connect-timeout under a second", oidc(o -> timeouts(o, Duration.ofMillis(999), null)),
                        "999", connect),
                refused("a negative connect-timeout", oidc(o -> timeouts(o, Duration.ofSeconds(-7), null)), "-7",
                        connect),
                refused("a connect-timeout over two minutes", oidc(o -> timeouts(o, Duration.ofSeconds(121), null)),
                        "121", connect),
                refused("a read-timeout of zero", oidc(o -> timeouts(o, null, Duration.ZERO)), "PT0S", read),
                refused("a read-timeout under a second", oidc(o -> timeouts(o, null, Duration.ofMillis(999))), "999",
                        read),
                refused("a read-timeout over two minutes", oidc(o -> timeouts(o, null, Duration.ofMinutes(37))),
                        "37", read),
                refused("a plain http website-url", website("http://www.example.com"), "www.example.com", website),
                refused("a website-url with a path", website("https://www.example.com/l3gal"), "l3gal", website),
                refused("a website-url with a query", website("https://www.example.com/?p=q7r"), "q7r", website),
                refused("a website-url with user info", website("https://w3b@www.example.com"), "w3b", website),
                refused("a website-url with a fragment", website("https://www.example.com/#f4g"), "f4g", website),
                refused("a relative website-url", website("www.example.com"), "www.example.com", website));
    }

    /**
     * Ruling 12, one case per kind of failed check: the web stays off and the application is not stopped. One
     * error line gives the check's message, which names the setting, never its value or the client secret.
     */
    @ParameterizedTest
    @MethodSource("refusedSettings")
    void aSettingThatFailsItsCheckTurnsTheWebOffWithOneErrorLine(UnaryOperator<WebProperties> change, String value,
                                                                 String message, CapturedOutput output) {
        WebProperties refused = change.apply(ON);
        int before = output.getAll().length();

        boolean on = WebSecurity.webIsOn(refused);

        assertThat(on).isFalse();
        List<String> lines = output.getAll().substring(before).lines().toList();
        assertThat(lines).singleElement().satisfies(line -> {
            assertThat(line).containsPattern("\\bERROR\\b");
            String text = line.substring(line.indexOf("web: "));
            assertThat(text).isEqualTo("web: " + message
                    + "; the web stays off until the setting is corrected and the service restarted");
            if (!value.isEmpty()) {
                assertThat(text).doesNotContain(value);
            }
            assertThat(text).doesNotContain(SECRET);
        });
    }

    @ParameterizedTest
    @NullAndEmptySource
    void aMissingClientSecretShowsAsNoneAndASetOneOnlyAsSet(String missing) {
        WebProperties.Oidc without = new WebProperties.Oidc("https://idp.example.com", null, null, null, null, "rl",
                missing, null, null);

        assertThat(without.toString()).contains("clientSecret=(none)");
        assertThat(OIDC.toString()).contains("clientSecret=(set)").doesNotContain(SECRET);
        assertThat(ON.toString()).contains("clientSecret=(set)").doesNotContain(SECRET);
    }

    @ParameterizedTest
    @ValueSource(strings = {"https://app.example.com", "https://app.example.com/", "HTTPS://app.example.com"})
    void theRedirectAddressIsBuiltFromTheBaseUrl(String base) {
        WebProperties web = new WebProperties(true, URI.create(base), OIDC, false, null, null);

        assertThat(web.redirectUri()).isEqualTo("https://app.example.com/login/oauth2/code/oidc");
    }

    @Test
    void theRedirectAddressKeepsTheLoopbackPort() {
        WebProperties web = new WebProperties(true, URI.create("http://localhost:18080"), OIDC, false, null, null);

        assertThat(web.redirectUri()).isEqualTo("http://localhost:18080/login/oauth2/code/oidc");
    }

    @Test
    void thereIsNoRedirectAddressWhileTheWebIsOff() {
        WebProperties off = new WebProperties(false, URI.create("https://app.example.com"), OIDC, false, null, null);

        assertThatThrownBy(off::redirectUri)
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("witnyx.web has no redirect address while it is off");
    }

    /**
     * Ruling 12: the security configuration is built whatever the settings, so the application starts; the web is
     * on only when it is enabled and every setting passes. With the web off, nothing is checked and nothing logged.
     */
    @Test
    void theWebIsOnOnlyWhenEnabledWithEverySettingPassing(CapturedOutput output) {
        WebProperties withoutSecret = oidc(o -> new WebProperties.Oidc(o.issuer(), o.authorizationUri(),
                o.tokenUri(), o.jwkSetUri(), null, o.clientId(), "", null, null)).apply(ON);
        ApiErrors errors = new ApiErrors(JsonMapper.builder().build(), java.time.Clock.systemUTC());
        WebProperties off = new WebProperties(false, null, null, false, null, null);

        assertThat(new WebSecurity(withoutSecret, errors)).isNotNull();
        assertThat(WebSecurity.webIsOn(ON)).isTrue();
        int before = output.getAll().length();
        assertThat(WebSecurity.webIsOn(off)).isFalse();
        assertThat(new WebSecurity(off, errors)).isNotNull();
        assertThat(new WebSecurity(ON, errors)).isNotNull();
        assertThat(output.getAll().substring(before)).isEmpty();
    }

    static Stream<String> notAnAddress() {
        return Stream.of("owner", "a@b.example,c@d.example", "a@b.example" + (char) 10, "a".repeat(250) + "@b.cd");
    }

    @ParameterizedTest
    @MethodSource("notAnAddress")
    void anOperatorContactThatIsNotOneAddressTurnsTheWebOff(String contact) {
        WebProperties web = new WebProperties(true, URI.create("https://app.example.com"), OIDC, false,
                URI.create("https://www.example.com"), contact);

        assertThatThrownBy(web::check).isInstanceOf(IllegalStateException.class)
                .hasMessage("witnyx.web.operator-contact must be one email address of at most 254 characters");
    }

    @Test
    void anEmptyOperatorContactPassesAndNullBecomesEmpty() {
        assertThat(new WebProperties(true, URI.create("https://app.example.com"), OIDC, false, null, null)
                .operatorContact()).isEmpty();
        new WebProperties(true, URI.create("https://app.example.com"), OIDC, false, null, "").check();
        new WebProperties(true, URI.create("https://app.example.com"), OIDC, false, null, "owner@example.com")
                .check();
    }

    private static Arguments refused(String name, UnaryOperator<WebProperties> change, String value, String message) {
        return Arguments.of(Named.of(name, change), value, message);
    }

    private static UnaryOperator<WebProperties> baseUrl(String base) {
        return web -> new WebProperties(true, base == null ? null : URI.create(base), web.oidc(), false,
                web.websiteUrl(), null);
    }

    private static UnaryOperator<WebProperties> oidc(UnaryOperator<WebProperties.Oidc> change) {
        return web -> new WebProperties(true, web.baseUrl(), change.apply(web.oidc()), false, web.websiteUrl(), null);
    }

    private static UnaryOperator<WebProperties> website(String address) {
        return web -> new WebProperties(true, web.baseUrl(), web.oidc(), false,
                address == null ? null : URI.create(address), null);
    }

    /** The settings with the given values in place of the current ones; a null argument keeps the current value. */
    private static WebProperties.Oidc with(WebProperties.Oidc oidc, String issuer, String authorization, String token,
                                           String jwks, String userInfo) {
        return new WebProperties.Oidc(issuer == null ? oidc.issuer() : issuer,
                authorization == null ? oidc.authorizationUri() : URI.create(authorization),
                token == null ? oidc.tokenUri() : URI.create(token),
                jwks == null ? oidc.jwkSetUri() : URI.create(jwks),
                userInfo == null ? oidc.userInfoUri() : URI.create(userInfo),
                oidc.clientId(), oidc.clientSecret(), oidc.connectTimeout(), oidc.readTimeout());
    }

    /** The settings with the given timeouts; a null argument keeps the current one. */
    private static WebProperties.Oidc timeouts(WebProperties.Oidc oidc, Duration connect, Duration read) {
        return new WebProperties.Oidc(oidc.issuer(), oidc.authorizationUri(), oidc.tokenUri(), oidc.jwkSetUri(),
                oidc.userInfoUri(), oidc.clientId(), oidc.clientSecret(),
                connect == null ? oidc.connectTimeout() : connect, read == null ? oidc.readTimeout() : read);
    }

    private static WebProperties bind(String... files) throws IOException {
        List<PropertySource<?>> sources = new ArrayList<>();
        for (String file : files) {
            sources.addAll(new YamlPropertySourceLoader().load(file, new ClassPathResource(file)));
        }
        return new Binder(ConfigurationPropertySources.from(sources), new PropertySourcesPlaceholdersResolver(sources))
                .bind("witnyx.web", WebProperties.class)
                .get();
    }

    private static WebProperties bind(Map<String, Object> properties) {
        return new Binder(ConfigurationPropertySources.from(new MapPropertySource("test", properties)))
                .bind("witnyx.web", WebProperties.class)
                .get();
    }
}
