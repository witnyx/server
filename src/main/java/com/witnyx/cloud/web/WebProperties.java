package com.witnyx.cloud.web;

import com.witnyx.cloud.alert.AlertProperties;
import org.jspecify.annotations.Nullable;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.net.URI;
import java.net.URISyntaxException;
import java.time.Duration;
import java.util.Locale;
import java.util.Set;

/**
 * {@code witnyx.web}: the web app and its sign-in through an OIDC provider (plan C5A, ruling 7). Off by default,
 * like alerts: then the web chain answers {@code 404} for everything and no sign-in address exists. While it is on,
 * {@link WebSecurity} runs {@link #check()} as the application starts. A setting that fails the check turns the web
 * off, not the service (plan C5B1, ruling 12): the start-up log names the setting in one error line, and uploads,
 * acknowledgements, health and the jobs keep working. A value that cannot be bound at all, such as a malformed
 * address or {@code enabled: ture}, still stops the service before the check runs. The provider's endpoints are set
 * here rather than discovered, so the service starts, and keeps archiving, while the provider is down. No message
 * and no {@link #toString()} ever shows the client secret.
 *
 * @param enabled        false turns the web app and the sign-in off
 * @param baseUrl        the public address of the application: {@code https}, or {@code http} to a loopback host,
 *                       with no path, user info, query or fragment. The provider sends the browser back to
 *                       {@link #redirectUri()}, built from it and never from a request's {@code Host} header.
 * @param oidc           the provider and this application's client registration with it
 * @param exportsEnabled false keeps dossier exports out of the web app until the owner has decided how a dossier is
 *                       bound to its origin (amendment A17); the admin command still exports
 * @param websiteUrl     the website that holds the service's legal pages (plan C5B2, ruling 12): {@code https}, or
 *                       {@code http} to a loopback host, with no path, user info, query or fragment.
 *                       {@link LegalPages} redirects to its pages. Null, as an empty value binds, means no website:
 *                       those addresses then answer {@code 404}.
 * @param operatorContact the address the web app shows where a person must write to the operator (plan M9b, ruling
 *                       M9b-5): one email address of at most 254 characters. Empty, as null becomes, means none:
 *                       the web app then says to ask the person who runs the server. It is public by design, served
 *                       at {@code /api/v1/instance}, and never logged.
 */
@ConfigurationProperties("witnyx.web")
public record WebProperties(boolean enabled, URI baseUrl, Oidc oidc, boolean exportsEnabled,
                            @Nullable URI websiteUrl, String operatorContact) {

    /** Where the provider sends the browser back to, after {@link #baseUrl()}. */
    public static final String REDIRECT_PATH = "/login/oauth2/code/oidc";

    private static final Set<String> LOOPBACK_HOSTS = Set.of("localhost", "127.0.0.1", "[::1]");
    private static final String WHEN_ON = " when witnyx.web.enabled is true";
    private static final String ENDPOINT_RULE = " must be an https URL (or http to a loopback host) with no user "
            + "info or fragment";
    private static final String TIMEOUT_RULE = " must be from 1 second to 2 minutes";
    private static final Duration SHORTEST_TIMEOUT = Duration.ofSeconds(1);
    private static final Duration LONGEST_TIMEOUT = Duration.ofMinutes(2);

    public WebProperties {
        operatorContact = operatorContact == null ? "" : operatorContact;
        oidc = oidc == null ? new Oidc(null, null, null, null, null, null, null, null, null) : oidc;
    }

    /**
     * Refuses settings the web app cannot work with. Does nothing while the web is off. The messages are fixed text
     * that names the setting, never its value.
     *
     * @throws IllegalStateException naming the first setting that is missing or not allowed
     */
    public void check() {
        if (!enabled) {
            return;
        }
        if (!isSite(baseUrl)) {
            throw new IllegalStateException("witnyx.web.base-url must be an https URL (or http to a loopback "
                    + "host) with no path, user info, query or fragment" + WHEN_ON);
        }
        if (websiteUrl != null && !isSite(websiteUrl)) {
            throw new IllegalStateException("witnyx.web.website-url, when set, must be an https URL (or http to "
                    + "a loopback host) with no path, user info, query or fragment");
        }
        if (!operatorContact.isEmpty() && !AlertProperties.isOneAddress(operatorContact)) {
            throw new IllegalStateException(
                    "witnyx.web.operator-contact must be one email address of at most 254 characters");
        }
        if (!isAddress(parse(oidc.issuer()), false)) {
            throw new IllegalStateException("witnyx.web.oidc.issuer must be an https URL (or http to a "
                    + "loopback host) with no user info, query or fragment" + WHEN_ON);
        }
        requireEndpoint(oidc.authorizationUri(), "witnyx.web.oidc.authorization-uri");
        requireEndpoint(oidc.tokenUri(), "witnyx.web.oidc.token-uri");
        requireEndpoint(oidc.jwkSetUri(), "witnyx.web.oidc.jwk-set-uri");
        if (oidc.userInfoUri() != null && !isAddress(oidc.userInfoUri(), true)) {
            throw new IllegalStateException("witnyx.web.oidc.user-info-uri, when set," + ENDPOINT_RULE);
        }
        if (oidc.clientId().isBlank()) {
            throw new IllegalStateException("witnyx.web.oidc.client-id must be set" + WHEN_ON);
        }
        if (oidc.clientSecret().isBlank()) {
            throw new IllegalStateException("witnyx.web.oidc.client-secret must be set, from "
                    + "WITNYX_OIDC_CLIENT_SECRET," + WHEN_ON);
        }
        requireTimeout(oidc.connectTimeout(), "witnyx.web.oidc.connect-timeout");
        requireTimeout(oidc.readTimeout(), "witnyx.web.oidc.read-timeout");
    }

    /**
     * {@code <base-url>/login/oauth2/code/oidc}, the address the provider sends the browser back to.
     *
     * @throws IllegalStateException when the web is off, or a setting does not pass {@link #check()}
     */
    public String redirectUri() {
        if (!enabled) {
            throw new IllegalStateException("witnyx.web has no redirect address while it is off");
        }
        check();
        return baseUrl.getScheme().toLowerCase(Locale.ROOT) + "://" + baseUrl.getRawAuthority() + REDIRECT_PATH;
    }

    private static void requireEndpoint(@Nullable URI endpoint, String setting) {
        if (!isAddress(endpoint, true)) {
            throw new IllegalStateException(setting + ENDPOINT_RULE + WHEN_ON);
        }
    }

    /** A timeout of 1 second to 2 minutes: shorter fails a working provider, longer holds a request too long. */
    private static void requireTimeout(Duration timeout, String setting) {
        if (timeout.compareTo(SHORTEST_TIMEOUT) < 0 || timeout.compareTo(LONGEST_TIMEOUT) > 0) {
            throw new IllegalStateException(setting + TIMEOUT_RULE + WHEN_ON);
        }
    }

    /** An address of a whole site: {@link #isAddress} with no query, and an empty or {@code /} path. */
    private static boolean isSite(@Nullable URI address) {
        return address != null && isAddress(address, false)
                && (address.getRawPath().isEmpty() || address.getRawPath().equals("/"));
    }

    /** An absolute https URL, or http to a loopback host, with a host and without user info or fragment. */
    private static boolean isAddress(@Nullable URI address, boolean queryAllowed) {
        if (address == null || !address.isAbsolute() || address.isOpaque() || address.getHost() == null
                || address.getRawUserInfo() != null || address.getRawFragment() != null
                || (!queryAllowed && address.getRawQuery() != null)) {
            return false;
        }
        String scheme = address.getScheme().toLowerCase(Locale.ROOT);
        return scheme.equals("https")
                || (scheme.equals("http") && LOOPBACK_HOSTS.contains(address.getHost().toLowerCase(Locale.ROOT)));
    }

    /** The issuer as a URI, or null when it is not one. The parser's message, which quotes it, is dropped. */
    private static @Nullable URI parse(String issuer) {
        try {
            return issuer.isBlank() ? null : new URI(issuer);
        } catch (URISyntaxException notAUri) {
            return null;
        }
    }

    /**
     * {@code witnyx.web.oidc}: the provider's issuer and endpoints, copied from its discovery document (the
     * runbook shows how), and this application's client at the provider.
     *
     * @param issuer           the provider's issuer identifier, exactly as its ID tokens name it
     * @param authorizationUri where the browser is sent to sign in
     * @param tokenUri         where the application exchanges the authorization code
     * @param jwkSetUri        where the application reads the keys that sign ID tokens
     * @param userInfoUri      the provider's UserInfo endpoint, for a provider whose ID token lacks the email
     *                         (amendment A7); null means the sign-in reads the ID token only
     * @param clientId         this application's client id at the provider
     * @param clientSecret     this application's client secret, from {@code WITNYX_OIDC_CLIENT_SECRET} only;
     *                         empty means none
     * @param connectTimeout   how long a call to the provider may take to connect (plan C5B1, ruling 8); 5 seconds
     *                         when not set
     * @param readTimeout      how long a call to the provider may take, from sending it to the end of the answer;
     *                         10 seconds when not set
     */
    public record Oidc(String issuer, URI authorizationUri, URI tokenUri, URI jwkSetUri, @Nullable URI userInfoUri,
                       String clientId, String clientSecret, Duration connectTimeout, Duration readTimeout) {

        /** The connect timeout when none is set. */
        public static final Duration DEFAULT_CONNECT_TIMEOUT = Duration.ofSeconds(5);

        /** The read timeout when none is set. */
        public static final Duration DEFAULT_READ_TIMEOUT = Duration.ofSeconds(10);

        public Oidc {
            issuer = issuer == null ? "" : issuer;
            clientId = clientId == null ? "" : clientId;
            clientSecret = clientSecret == null ? "" : clientSecret;
            connectTimeout = connectTimeout == null ? DEFAULT_CONNECT_TIMEOUT : connectTimeout;
            readTimeout = readTimeout == null ? DEFAULT_READ_TIMEOUT : readTimeout;
        }

        /** The record's fields, with {@code (set)} or {@code (none)} in place of the client secret. */
        @Override
        public String toString() {
            return "Oidc[issuer=" + issuer + ", authorizationUri=" + authorizationUri + ", tokenUri=" + tokenUri
                    + ", jwkSetUri=" + jwkSetUri + ", userInfoUri=" + userInfoUri + ", clientId=" + clientId
                    + ", clientSecret=" + (clientSecret.isEmpty() ? "(none)" : "(set)") + ", connectTimeout="
                    + connectTimeout + ", readTimeout=" + readTimeout + "]";
        }
    }
}
