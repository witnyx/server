package com.witnyx.cloud.demo;

import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;

import java.io.IOException;
import java.net.URI;
import java.util.Locale;

/**
 * Moves a page asked for on {@code localhost} to the demo's own address (plan M9c, ruling M9c-4 and review focus 3).
 * The session cookie is kept for the host name the browser used, and the provider sends the browser back to the base
 * URL's, {@code 127.0.0.1}; a sign-in begun on {@code http://localhost:8080} would come back to a browser without
 * its session and fail with no clear reason. So a {@code GET} or {@code HEAD} whose host name is {@code localhost} is
 * answered {@code 302}, to the same path and query on the base URL, before any other filter. {@code /actuator} and
 * everything under it is not moved: compose's health check asks {@code /actuator/health/readiness} with
 * {@code Host: localhost}. It logs nothing.
 */
final class DemoLocalhostFilter implements Filter {

    private static final String LOCALHOST = "localhost";
    private static final String ACTUATOR = "/actuator";

    /** The base URL's scheme and authority, to which the request's own path and query are added. */
    private final String site;

    DemoLocalhostFilter(URI baseUrl) {
        this.site = baseUrl.getScheme().toLowerCase(Locale.ROOT) + "://" + baseUrl.getRawAuthority();
    }

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        HttpServletRequest http = (HttpServletRequest) request;
        if (!moves(http)) {
            chain.doFilter(request, response);
            return;
        }
        String query = http.getQueryString();
        HttpServletResponse answer = (HttpServletResponse) response;
        answer.setStatus(HttpServletResponse.SC_FOUND);
        answer.setHeader(HttpHeaders.LOCATION, site + http.getRequestURI() + (query == null ? "" : "?" + query));
    }

    /**
     * True for a {@code GET} or {@code HEAD} on host {@code localhost}, outside {@code /actuator}. The address is
     * read decoded, as the servlet path and the path info, as Spring MVC routes it.
     */
    private static boolean moves(HttpServletRequest request) {
        String method = request.getMethod();
        if (!("GET".equals(method) || "HEAD".equals(method)) || !LOCALHOST.equalsIgnoreCase(request.getServerName())) {
            return false;
        }
        String info = request.getPathInfo();
        String path = request.getServletPath() + (info == null ? "" : info);
        return !(path.equals(ACTUATOR) || path.startsWith(ACTUATOR + "/"));
    }
}
