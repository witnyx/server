package com.witnyx.cloud.web;

/**
 * {@code GET /api/v1/signup}: the two documents the sign-up page asks the person to accept (plan M7, interface M7-3),
 * each with its address on the website and its version. No email address: the page names none.
 *
 * @param termsUrl     the beta terms on the website
 * @param termsVersion the beta terms' version, as the website's page names it
 * @param dpaUrl       the processing agreement on the website
 * @param dpaVersion   the processing agreement's version, as the website's page names it
 */
public record SignUpTerms(String termsUrl, String termsVersion, String dpaUrl, String dpaVersion) {
}
