package com.witnyx.cloud.web;

import org.apache.catalina.session.ManagerBase;
import org.apache.catalina.session.StandardManager;
import org.apache.coyote.http11.AbstractHttp11Protocol;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.tomcat.TomcatConnectorCustomizer;
import org.springframework.boot.tomcat.TomcatContextCustomizer;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Clock;

/**
 * Tomcat's settings that Spring Boot has no property for (plan C5B1, ruling 5). The forwarded headers are set in
 * {@code application.yml} instead ({@code server.forward-headers-strategy} and {@code server.tomcat.remoteip}, ruling
 * 4 and amendment A2): Tomcat's remote-IP valve believes them only from the proxy's address,
 * {@code WITNYX_PROXY_ADDRESS}, so behind the proxy {@code request.getRemoteAddr()} is the client's address and
 * {@code request.isSecure()} is true.
 * <ul>
 *   <li>{@code 100 Continue} is sent only when the application starts reading a body, so a client that reaches Tomcat
 *       directly and waits for it gets an upload's refusal ({@code 401}, {@code 429}) before it sends the body. Behind
 *       the proxy, the proxy answers {@code 100 Continue} itself (amendment A23).</li>
 *   <li>Tomcat keeps at most {@code witnyx.limits.max-sessions} sessions, and {@link SessionCapFilter} answers a
 *       sign-in's start that needs one more {@code 503}.</li>
 * </ul>
 * The sessions and their cap live in this one application's memory (ruling 17).
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public class TomcatTuning {

    /** Tomcat's {@code continueResponseTiming} that sends {@code 100 Continue} on the first read of the body. */
    static final String CONTINUE_ON_READ = "onRead";

    /**
     * {@code continueResponseTiming=onRead} on the HTTP connector (C2 follow-up). Tomcat's default sends
     * {@code 100 Continue} as soon as it has read a request's head, before the application has looked at it. Tomcat
     * refuses a value it does not know, so a wrong one stops the application at start.
     */
    @Bean
    TomcatConnectorCustomizer continueOnRead() {
        return connector -> {
            if (!(connector.getProtocolHandler() instanceof AbstractHttp11Protocol<?> http)) {
                throw new IllegalStateException("the HTTP connector is not HTTP/1.1, so its 100 Continue timing "
                        + "cannot be set");
            }
            http.setContinueResponseTiming(CONTINUE_ON_READ);
        };
    }

    /**
     * The cap on sessions. Spring Boot gives the context no session manager while sessions are not persistent, and
     * Tomcat would make a {@link StandardManager} when the context starts; this makes it now, keeping nothing across
     * a restart as before, so that its cap can be set.
     */
    @Bean
    TomcatContextCustomizer sessionCap(LimitProperties limits) {
        return context -> {
            if (context.getManager() == null) {
                StandardManager manager = new StandardManager();
                manager.setPathname(null);
                context.setManager(manager);
            }
            if (!(context.getManager() instanceof ManagerBase manager)) {
                throw new IllegalStateException("the session manager takes no cap on sessions");
            }
            manager.setMaxActiveSessions(limits.maxSessions());
        };
    }

    /** The answer at the cap, just before Spring Security's filters. */
    @Bean
    FilterRegistrationBean<SessionCapFilter> sessionCapFilter(LimitProperties limits, Clock clock) {
        FilterRegistrationBean<SessionCapFilter> registration =
                new FilterRegistrationBean<>(new SessionCapFilter(limits.maxSessions(), clock));
        registration.setOrder(SessionCapFilter.ORDER);
        return registration;
    }
}
