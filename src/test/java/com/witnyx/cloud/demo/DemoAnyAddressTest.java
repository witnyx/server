package com.witnyx.cloud.demo;

import com.witnyx.cloud.web.SignIn;
import com.witnyx.cloud.web.WebProperties;
import com.witnyx.cloud.web.WebSession;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * The demo started with its port on every address, not {@code 127.0.0.1} only (plan M9c, review focus 1): a browser
 * on another of this machine's addresses reaches the sign-in, and still needs the code. The code is the gate, not
 * the address.
 */
class DemoAnyAddressTest extends DemoTest {

    private static final HttpClient HTTP = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();

    @Autowired
    private WebProperties web;

    @Test
    void fromAnotherAddressTheSignInStillNeedsTheCode() throws Exception {
        Optional<String> address = otherAddress();
        assumeTrue(address.isPresent(), "this machine has no up, non-loopback IPv4 address");
        URI other = URI.create("http://" + address.get() + ":" + port());
        WebSession browser = WebSession.signedOut(other);

        assertThat(browser.get("/api/v1/me").statusCode()).isEqualTo(401);

        HttpResponse<String> start = browser.get(SignIn.START);
        assertThat(start.statusCode()).isEqualTo(302);
        String authorize = start.headers().firstValue("Location").orElseThrow();
        assertThat(authorize).startsWith(baseUrl() + DemoOidcController.AUTHORIZE_PATH + "?");
        HttpResponse<String> form = browser.get(DemoSignIn.pathAndQuery(authorize).toString());
        assertThat(form.statusCode()).isEqualTo(200);
        String request = DemoSignIn.requestId(form.body());

        for (Map<String, String> fields : List.of(Map.of("request", request),
                Map.of("request", request, "code", DemoSignIn.wrongCode(code())))) {
            HttpResponse<byte[]> refused = browser.postForm(DemoOidcController.AUTHORIZE_PATH, fields);
            assertThat(refused.statusCode()).as(fields.keySet().toString()).isEqualTo(200);
            assertThat(refused.headers().firstValue("Location")).isEmpty();
            assertThat(new String(refused.body(), StandardCharsets.UTF_8)).contains("That code is not right.");
        }

        HttpResponse<String> token = HTTP.send(HttpRequest.newBuilder(other.resolve(DemoOidcController.TOKEN_PATH))
                .header("Authorization", "Basic " + Base64.getEncoder().encodeToString(
                        (web.oidc().clientId() + ":" + web.oidc().clientSecret()).getBytes(StandardCharsets.UTF_8)))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString("grant_type=authorization_code&code=made-up&redirect_uri="
                        + URLEncoder.encode(web.redirectUri(), StandardCharsets.UTF_8)
                        + "&code_verifier=" + "v".repeat(43)))
                .build(), HttpResponse.BodyHandlers.ofString());
        assertThat(token.statusCode()).isEqualTo(400);
        assertThat(token.body()).isEqualTo("{\"error\":\"invalid_grant\"}");

        HttpResponse<byte[]> approved = browser.postForm(DemoOidcController.AUTHORIZE_PATH,
                Map.of("request", request, "code", code()));
        assertThat(approved.statusCode()).isEqualTo(302);
        assertThat(approved.headers().firstValue("Location")).hasValueSatisfying(callback -> assertThat(callback)
                .startsWith(baseUrl() + WebProperties.REDIRECT_PATH + "?code=").contains("&state="));
    }

    /** An address of this machine that is up, IPv4, and neither loopback nor link-local; empty when there is none. */
    private static Optional<String> otherAddress() throws SocketException {
        return NetworkInterface.networkInterfaces()
                .filter(DemoAnyAddressTest::upAndPhysical)
                .flatMap(NetworkInterface::inetAddresses)
                .filter(Inet4Address.class::isInstance)
                .filter(each -> !each.isLoopbackAddress() && !each.isLinkLocalAddress() && !each.isAnyLocalAddress())
                .map(InetAddress::getHostAddress)
                .findFirst();
    }

    private static boolean upAndPhysical(NetworkInterface network) {
        try {
            return network.isUp() && !network.isLoopback() && !network.isVirtual() && !network.isPointToPoint();
        } catch (SocketException e) {
            return false;
        }
    }
}
