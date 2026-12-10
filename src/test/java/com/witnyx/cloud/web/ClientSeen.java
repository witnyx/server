package com.witnyx.cloud.web;

import jakarta.servlet.Filter;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.core.Ordered;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Test only: what the application sees of a request's client once Tomcat's remote-IP valve has run (plan C5B1, ruling
 * 4). A servlet filter before every other one answers {@code GET /test/client-seen} with one {@code name=value} line
 * each for {@code request.getRemoteAddr()}, {@code isSecure()}, {@code getScheme()}, {@code getServerName()} and
 * {@code getServerPort()}, and for the {@code X-Forwarded-For} header as the application can still read it
 * ({@code (none)} when it is gone). Every later filter and controller gets the same request, so this is what they
 * read too. Import it into a test class.
 */
@TestConfiguration(proxyBeanMethods = false)
public class ClientSeen {

    /** The address it answers. */
    static final String PATH = "/test/client-seen";

    @Bean
    FilterRegistrationBean<Filter> clientSeenFilter() {
        Filter filter = (request, response, chain) -> {
            HttpServletRequest http = (HttpServletRequest) request;
            String forwardedFor = http.getHeader("X-Forwarded-For");
            String answer = "remote-address=" + http.getRemoteAddr() + "\n"
                    + "secure=" + http.isSecure() + "\n"
                    + "scheme=" + http.getScheme() + "\n"
                    + "server-name=" + http.getServerName() + "\n"
                    + "server-port=" + http.getServerPort() + "\n"
                    + "x-forwarded-for=" + (forwardedFor == null ? "(none)" : forwardedFor) + "\n";
            HttpServletResponse out = (HttpServletResponse) response;
            out.setContentType("text/plain;charset=UTF-8");
            out.getWriter().write(answer);
        };
        FilterRegistrationBean<Filter> registration = new FilterRegistrationBean<>(filter);
        registration.addUrlPatterns(PATH);
        registration.setOrder(Ordered.HIGHEST_PRECEDENCE);
        return registration;
    }

    /**
     * Asks the application on {@code port} from {@code 127.0.0.1}, with {@code headers} as name and value pairs, and
     * returns its answer by name.
     */
    static Map<String, String> ask(int port, String... headers) throws IOException, InterruptedException {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + PATH)).GET();
        if (headers.length > 0) {
            request.headers(headers);
        }
        try (HttpClient http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build()) {
            HttpResponse<String> response = http.send(request.build(),
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (response.statusCode() != 200) {
                throw new IllegalStateException("the client-seen filter answered " + response.statusCode());
            }
            Map<String, String> seen = new LinkedHashMap<>();
            response.body().lines().forEach(line -> {
                int equals = line.indexOf('=');
                seen.put(line.substring(0, equals), line.substring(equals + 1));
            });
            return seen;
        }
    }
}
