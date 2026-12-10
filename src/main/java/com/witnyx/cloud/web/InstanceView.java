package com.witnyx.cloud.web;

import org.jspecify.annotations.Nullable;

/**
 * {@code GET /api/v1/instance}: what the web app needs to know about the server that runs it (plan M9b, ruling
 * M9b-5). No session is needed. Later plans may add fields.
 *
 * @param operatorContact the operator's public contact address, or null when none is set
 * @param legalPages      whether the legal pages exist: true when a website address is set
 * @param demo            whether this is the demo (the {@code demo} profile is active): the web app then shows its
 *                        "Demo" strip on every page (plan M9c, ruling M9c-10)
 */
public record InstanceView(@Nullable String operatorContact, boolean legalPages, boolean demo) {
}
