package com.witnyx.cloud.alert;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ExceptionHandler;

/**
 * Failures in {@link AckController}: the fixed {@code 500} page of {@link AckPages}, so Spring Boot's own error
 * answer, which names the request's path, never quotes the token. The failure is logged by its class name only: a
 * message or a stack trace could quote the token or a person's data.
 */
@ControllerAdvice(assignableTypes = AckController.class)
public class AckErrors {

    private static final Logger log = LoggerFactory.getLogger(AckErrors.class);

    @ExceptionHandler(Exception.class)
    ResponseEntity<String> failed(Exception e) {
        log.error("ack: a request failed with {}; answered the error page", e.getClass().getName());
        return AckPages.failed();
    }
}
