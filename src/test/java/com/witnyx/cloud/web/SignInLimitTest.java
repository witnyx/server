package com.witnyx.cloud.web;

import jakarta.servlet.DispatcherType;
import org.apache.catalina.Context;
import org.apache.catalina.session.ManagerBase;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.security.autoconfigure.web.servlet.SecurityFilterProperties;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.tomcat.TomcatWebServer;
import org.springframework.boot.web.server.servlet.context.ServletWebServerApplicationContext;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.ApplicationContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.EnumSet;
import java.util.List;
import java.util.StringJoiner;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The per-address limit on the sign-in over real HTTP (plan C5B1, ruling 6 and amendments A1, A2 and A7), at three
 * requests a minute. The test is the proxy ({@code WITNYX_PROXY_ADDRESS} is {@code 127.0.0.1/32}), so each test
 * chooses its client's address with {@code X-Forwarded-For}, as the proxy sets it, and uses addresses of its own.
 */
@ExtendWith(OutputCaptureExtension.class)
@TestPropertySource(properties = "witnyx.limits.sign-ins-per-minute=3")
class SignInLimitTest extends WebTest {

    private static final int LIMIT = 3;
    private static final AtomicInteger NEXT_ADDRESS = new AtomicInteger();
    private static final HttpClient HTTP = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();

    @Autowired
    ApplicationContext context;

    @DynamicPropertySource
    static void theTestIsTheProxy(DynamicPropertyRegistry registry) {
        registry.add("WITNYX_PROXY_ADDRESS", () -> "127.0.0.1/32");
    }

    @AfterAll
    static void closeTheClient() {
        HTTP.close();
    }

    @Test
    void theFilterRunsBeforeTheSessionCapAndSpringSecurityForRequestsOnly() {
        FilterRegistrationBean<?> registration = context.getBean("clientLimitFilter", FilterRegistrationBean.class);
        FilterRegistrationBean<?> sessionCap = context.getBean("sessionCapFilter", FilterRegistrationBean.class);

        assertThat(registration.getFilter()).isInstanceOf(ClientLimitFilter.class);
        assertThat(registration.getOrder()).isEqualTo(-102)
                .isLessThan(sessionCap.getOrder())
                .isLessThan(SecurityFilterProperties.DEFAULT_FILTER_ORDER);
        assertThat(registration.determineDispatcherTypes()).isEqualTo(EnumSet.of(DispatcherType.REQUEST));
    }

    /**
     * Every method and every form of the two addresses counts: three requests pass on (whatever they then answer),
     * the fourth is {@code 429} with the short page and no cookie. Spring Security's firewall refuses the {@code ;}
     * and {@code %} forms after they counted.
     */
    @ParameterizedTest
    @CsvSource({
            "GET,     /oauth2/authorization/oidc",
            "HEAD,    /oauth2/authorization/oidc",
            "OPTIONS, /oauth2/authorization/oidc",
            "POST,    /oauth2/authorization/oidc",
            "GET,     /oauth2/authorization/oidc/",
            "GET,     /oauth2/authorization/oidc;x=1",
            "GET,     /oauth2/%61uthorization/oidc",
            "GET,     /login/oauth2/code/oidc?code=a&state=b",
            "HEAD,    /login/oauth2/code/oidc?code=a&state=b",
            "GET,     /login/oauth2/code/oidc;x=1?code=a&state=b"})
    void everyMethodAndFormOfTheSignInsAddressesCounts(String method, String path) {
        String address = newAddress();
        for (int i = 0; i < LIMIT; i++) {
            assertThat(send(method, path, address, null).statusCode()).isNotEqualTo(429);
        }

        HttpResponse<String> refused = send(method, path, address, null);

        assertThat(refused.statusCode()).isEqualTo(429);
        assertThat(refused.headers().firstValue("Retry-After")).hasValue("60");
        assertThat(refused.headers().firstValue("Content-Type")).hasValue("text/plain;charset=UTF-8");
        assertThat(refused.headers().firstValue("Cache-Control")).hasValue("no-store");
        assertThat(refused.headers().allValues("Set-Cookie")).isEmpty();
        assertThat(refused.body()).isEqualTo(method.equals("HEAD") ? "" : ClientLimitFilter.TOO_MANY_PAGE);
    }

    /** A refused start makes no session: Tomcat keeps as many as before, and the answer sets no cookie. */
    @Test
    void aRefusedRequestCreatesNoSession() {
        String address = newAddress();
        for (int i = 0; i < LIMIT; i++) {
            assertThat(send("GET", SignIn.START, address, null).statusCode()).isEqualTo(302);
        }
        int sessions = sessions().getActiveSessions();

        for (int i = 0; i < 5; i++) {
            HttpResponse<String> refused = send("GET", SignIn.START, address, null);
            assertThat(refused.statusCode()).isEqualTo(429);
            assertThat(refused.headers().allValues("Set-Cookie")).isEmpty();
        }

        assertThat(sessions().getActiveSessions()).isEqualTo(sessions);
    }

    /**
     * Past the limit the callback does not reach the provider: its code is still unused a minute later, when the
     * same callback signs the person in. The test provider exchanges a code only once.
     */
    @Test
    void pastTheLimitTheCallbackDoesNotReachTheProvider() throws Exception {
        String address = newAddress();
        String email = newEmail();
        newPerson(newTenant().id(), email);
        PROVIDER.signInAs(newSubject(), email, true, PERSON_NAME);
        HttpResponse<String> start = send("GET", SignIn.START, address, null);
        assertThat(start.statusCode()).isEqualTo(302);
        String cookies = cookies(start);
        HttpResponse<String> approved = HTTP.send(
                HttpRequest.newBuilder(URI.create(start.headers().firstValue("Location").orElseThrow())).GET().build(),
                HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        URI callback = URI.create(approved.headers().firstValue("Location").orElseThrow());
        String callbackPath = callback.getRawPath() + "?" + callback.getRawQuery();
        for (int i = 1; i < LIMIT; i++) {
            send("GET", SignIn.START, address, null);
        }

        assertThat(send("GET", callbackPath, address, cookies).statusCode()).isEqualTo(429);
        clock.advance(Duration.ofMinutes(1));
        HttpResponse<String> signedIn = send("GET", callbackPath, address, cookies);

        assertThat(signedIn.statusCode()).isEqualTo(302);
        assertThat(signedIn.headers().firstValue("Location")).hasValue(SignIn.SIGNED_IN);
    }

    @Test
    void theLimitIsPerAddressAndOtherAddressesOfTheServiceAreNotLimited() {
        String address = newAddress();
        for (int i = 0; i < LIMIT; i++) {
            send("GET", SignIn.START, address, null);
        }
        assertThat(send("GET", SignIn.START, address, null).statusCode()).isEqualTo(429);

        assertThat(send("GET", SignIn.START, newAddress(), null).statusCode()).isEqualTo(302);
        assertThat(send("GET", "/", address, null).statusCode()).isEqualTo(200);
        assertThat(send("GET", "/api/v1/me", address, null).statusCode()).isEqualTo(401);
    }

    /** One client usually holds a whole {@code /64}, so its addresses share one count (amendment A1). */
    @Test
    void ipv6AddressesInOneSlash64ShareOneCount() {
        String network = "2001:db8:" + Integer.toHexString(NEXT_ADDRESS.incrementAndGet()) + ":";
        for (int i = 0; i < LIMIT; i++) {
            send("GET", SignIn.START, network + "1::" + (i + 1), null);
        }

        assertThat(send("GET", SignIn.START, network + "1:ffff::9", null).statusCode()).isEqualTo(429);
        assertThat(send("GET", SignIn.START, network + "2::1", null).statusCode()).isEqualTo(302);
    }

    @Test
    void aNewMinuteLetsTheAddressInAgain() {
        String address = newAddress();
        for (int i = 0; i < LIMIT; i++) {
            send("GET", SignIn.START, address, null);
        }
        clock.advance(Duration.ofSeconds(45));
        HttpResponse<String> refused = send("GET", SignIn.START, address, null);
        assertThat(refused.statusCode()).isEqualTo(429);
        assertThat(refused.headers().firstValue("Retry-After")).hasValue("15");

        clock.advance(Duration.ofSeconds(15));

        assertThat(send("GET", SignIn.START, address, null).statusCode()).isEqualTo(302);
    }

    /** From the trusted proxy, Tomcat takes the forwarded header away, so nothing warns about it. */
    @Test
    void forwardedHeadersFromTheProxyRaiseNoWarning(CapturedOutput output) {
        int before = output.getAll().length();

        send("GET", SignIn.START, newAddress(), null);

        assertThat(output.getAll().substring(before)).doesNotContain("forwarded headers arrived");
    }

    /** An address of its own for each test: 198.51.100.0/24, then 203.0.113.0/24. */
    private static String newAddress() {
        int n = NEXT_ADDRESS.incrementAndGet();
        return n < 255 ? "198.51.100." + n : "203.0.113." + (n - 254);
    }

    /** {@code method path} from the proxy, for the client at {@code address}, with {@code cookies} when not null. */
    private HttpResponse<String> send(String method, String path, String address, String cookies) {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path))
                .method(method, HttpRequest.BodyPublishers.noBody())
                .header("X-Forwarded-For", address);
        if (cookies != null) {
            request.header("Cookie", cookies);
        }
        try {
            return HTTP.send(request.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("interrupted", e);
        }
    }

    /** The cookies an answer sets, as a {@code Cookie} header sends them back. */
    private static String cookies(HttpResponse<String> response) {
        StringJoiner header = new StringJoiner("; ");
        List<String> set = response.headers().allValues("Set-Cookie");
        set.forEach(cookie -> header.add(cookie.split(";", 2)[0]));
        return header.toString();
    }

    private ManagerBase sessions() {
        TomcatWebServer server = (TomcatWebServer) ((ServletWebServerApplicationContext) context).getWebServer();
        return (ManagerBase) ((Context) server.getTomcat().getHost().findChildren()[0]).getManager();
    }
}
