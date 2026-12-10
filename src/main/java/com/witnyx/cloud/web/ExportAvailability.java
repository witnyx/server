package com.witnyx.cloud.web;

/**
 * {@code GET /api/v1/exports/availability}: whether the web app offers dossier exports (plan C5A, amendment A17).
 * While it is false, the page says exports are not available yet instead of showing the export form.
 *
 * @param enabled true only when {@code witnyx.web.exports-enabled} is true
 */
public record ExportAvailability(boolean enabled) {
}
