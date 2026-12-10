package com.witnyx.cloud.web;

import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.core.env.Environment;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * {@code GET /api/v1/instance} (plan M9b, ruling M9b-5): the operator's contact and whether the legal pages exist.
 * It answers without a session and sets no cookie ({@link WebSecurity} permits it before the session check). The
 * contact is an address the operator chose to publish; it is never logged. It also says whether this is the demo
 * (plan M9c, ruling M9c-10); this file is one of the four outside the demo's package that may name the profile.
 */
@RestController
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public class InstanceController {

    /** The one address of this API. */
    public static final String PATH = "/api/v1/instance";

    private final WebProperties properties;

    private final boolean demo;

    public InstanceController(WebProperties properties, Environment environment) {
        this.properties = properties;
        this.demo = environment.matchesProfiles("demo");
    }

    /** The operator's contact (null when empty), whether a website holds the legal pages, and whether this is the demo. */
    @GetMapping(path = PATH, produces = MediaType.APPLICATION_JSON_VALUE)
    public InstanceView instance() {
        String contact = properties.operatorContact();
        return new InstanceView(contact.isEmpty() ? null : contact, properties.websiteUrl() != null, demo);
    }
}
