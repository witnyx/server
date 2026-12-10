package com.witnyx.cloud.web;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.io.Resource;
import org.springframework.http.CacheControl;
import org.springframework.web.servlet.config.annotation.ResourceHandlerRegistry;
import org.springframework.web.servlet.config.annotation.ViewControllerRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;
import org.springframework.web.servlet.resource.PathResourceResolver;

import java.io.IOException;
import java.time.Duration;

/**
 * Serves the web app (plan C5A, ruling 20) from {@code witnyx.web.app-location} (amendment A21): the jar's
 * {@code static/}, where Maven copies {@code web/dist}, unless a test points it elsewhere. Spring Boot's own static
 * file handling is off ({@code spring.web.resources.add-mappings: false}), so nothing else is served.
 * <ul>
 *   <li>{@code /} and the files at the top level, {@code index.html} among them, are revalidated on every use
 *       ({@code Cache-Control: no-cache}).</li>
 *   <li>{@code GET /services/**} and {@code /findings/**}, the web app's own routes, answer with {@code index.html},
 *       so a reload or a shared link works; so do {@code /signup} and {@code /welcome} (plan M7), which the web chain
 *       lets through only while sign-up is on.</li>
 *   <li>The hashed files under {@code /assets/} are cached by everyone for a year: a new build has new names.</li>
 * </ul>
 * While there is no {@code index.html} (no web build), all of these answer {@code 404}. The web chain decides who
 * may reach them ({@link WebSecurity}).
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public class WebAppRoutes implements WebMvcConfigurer {

    static final String INDEX = "index.html";

    private final String location;

    public WebAppRoutes(@Value("${witnyx.web.app-location:classpath:/static/}") String location) {
        this.location = location.endsWith("/") ? location : location + "/";
    }

    @Override
    public void addViewControllers(ViewControllerRegistry registry) {
        registry.addViewController("/").setViewName("forward:/" + INDEX);
    }

    @Override
    public void addResourceHandlers(ResourceHandlerRegistry registry) {
        registry.addResourceHandler("/assets/**")
                .addResourceLocations(location + "assets/")
                .setCacheControl(CacheControl.maxAge(Duration.ofDays(365)).cachePublic().immutable());
        registry.addResourceHandler("/services/**", "/findings/**", "/signup", "/welcome")
                .addResourceLocations(location)
                .setCacheControl(CacheControl.noCache())
                .resourceChain(false)
                .addResolver(new IndexResolver());
        registry.addResourceHandler("/*")
                .addResourceLocations(location)
                .setCacheControl(CacheControl.noCache());
    }

    /** Resolves every path to the location's {@code index.html}, when it is there. */
    private static final class IndexResolver extends PathResourceResolver {

        @Override
        protected Resource getResource(String resourcePath, Resource location) throws IOException {
            Resource index = location.createRelative(INDEX);
            return index.isReadable() ? index : null;
        }
    }
}
