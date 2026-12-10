package com.witnyx.cloud.alert;

import jakarta.servlet.FilterChain;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Set;

/**
 * Answers every method but GET, HEAD and POST under {@code /ack} with the fixed {@code 405} page of
 * {@link AckPages}, before Spring MVC sees the request. Otherwise Spring MVC would answer {@code OPTIONS} itself,
 * without the page headers, and another method with Spring Boot's own error answer. {@code TRACE} never gets here:
 * Tomcat refuses it before any filter runs, and Boot's error answer for it names no path
 * ({@code spring.web.error.include-path: never}).
 */
@Component
public class AckMethodFilter extends OncePerRequestFilter {

    private static final Set<String> ANSWERED_BY_THE_CONTROLLER = Set.of("GET", "HEAD", "POST");

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getServletPath();
        boolean ack = path.equals("/ack") || path.startsWith("/ack/");
        return !ack || ANSWERED_BY_THE_CONTROLLER.contains(request.getMethod());
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws IOException {
        ResponseEntity<String> page = AckPages.notAllowed();
        byte[] body = page.getBody().getBytes(StandardCharsets.UTF_8);
        response.setStatus(page.getStatusCode().value());
        page.getHeaders().forEach((name, values) -> values.forEach(value -> response.addHeader(name, value)));
        response.setContentLength(body.length);
        response.getOutputStream().write(body);
    }
}
