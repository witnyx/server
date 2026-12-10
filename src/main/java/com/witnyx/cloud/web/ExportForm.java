package com.witnyx.cloud.web;

import org.jspecify.annotations.Nullable;
import org.springframework.format.annotation.DateTimeFormat;

import java.time.LocalDate;
import java.util.UUID;

/**
 * The export form of {@code POST /api/v1/exports} (plan C5A, ruling 17, interface 4 and amendment A35), sent as
 * {@code application/x-www-form-urlencoded} with the CSRF token as {@code _csrf}. An empty field counts as absent.
 * The form always names its scope; one without it is refused like any other scope.
 *
 * @param scope         {@code service} or {@code vulnerability}
 * @param service       the service, for {@code service}
 * @param from          the period's first day, UTC, {@code uuuu-MM-dd}, for {@code service}
 * @param to            the period's last day, included, UTC, {@code uuuu-MM-dd}, for {@code service}
 * @param vulnerability the identifier, for {@code vulnerability}
 */
public record ExportForm(String scope, @Nullable UUID service,
                         @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) @Nullable LocalDate from,
                         @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) @Nullable LocalDate to,
                         @Nullable String vulnerability) {
}
