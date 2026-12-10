package com.witnyx.cloud.alert;

import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.mail.autoconfigure.MailProperties;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Refuses to start the application when alerts are enabled and mail would leave this host without TLS (ruling 17).
 * With {@code witnyx.alerts.enabled} true, {@code spring.mail.host} must be set, and unless it is a loopback
 * name, one of these must hold: {@code spring.mail.properties.mail.smtp.starttls.required} is {@code true}
 * (STARTTLS, required); {@code spring.mail.ssl.enabled} is true with the protocol {@code smtp} (TLS from the first
 * byte, which Spring Boot turns into {@code mail.smtp.ssl.enable}); or {@code spring.mail.protocol} is
 * {@code smtps}. It also refuses when any of {@code connectiontimeout}, {@code timeout} and {@code writetimeout} is
 * missing under {@code mail.<protocol>} for the protocol in use (Angus Mail reads only that protocol's properties,
 * so a stalled server would otherwise block the radar job). The settings are read as Spring Boot's mail starter
 * binds them. The messages are fixed text and quote no setting.
 */
@Component
public class MailSettingsCheck {

    private static final Set<String> LOOPBACK_HOSTS = Set.of("localhost", "127.0.0.1", "::1", "[::1]");

    private static final List<String> TIMEOUTS = List.of("connectiontimeout", "timeout", "writetimeout");

    public MailSettingsCheck(AlertProperties alerts, Environment environment) {
        MailProperties mail = Binder.get(environment).bindOrCreate("spring.mail", MailProperties.class);
        check(alerts.enabled(), mail.getHost(), mail.getProtocol(), mail.getSsl().isEnabled(), mail.getProperties());
    }

    /**
     * @throws IllegalStateException when alerts are enabled and the mail settings do not pass
     */
    static void check(boolean alertsEnabled, String host, String protocol, boolean sslEnabled,
                      Map<String, String> properties) {
        if (!alertsEnabled) {
            return;
        }
        if (host == null || host.isBlank()) {
            throw new IllegalStateException("spring.mail.host must be set when witnyx.alerts.enabled is true");
        }
        boolean loopback = LOOPBACK_HOSTS.contains(host.toLowerCase(Locale.ROOT));
        boolean smtps = "smtps".equals(protocol);
        boolean implicitTls = sslEnabled && "smtp".equals(protocol);
        // Read as Angus Mail reads a boolean property: "true" in any case, nothing else.
        boolean startTls = "true".equalsIgnoreCase(properties.get("mail.smtp.starttls.required"));
        if (!loopback && !smtps && !implicitTls && !startTls) {
            throw new IllegalStateException("alert emails need TLS: set "
                    + "spring.mail.properties.mail.smtp.starttls.required to true, spring.mail.ssl.enabled to true, "
                    + "or spring.mail.protocol to smtps; plain SMTP is allowed to a loopback host only");
        }
        // Angus Mail reads mail.<protocol>.*, so only the timeouts of the protocol in use apply.
        String active = protocol == null || protocol.isBlank() ? "smtp" : protocol;
        for (String name : TIMEOUTS) {
            String value = properties.get("mail." + active + "." + name);
            if (value == null || value.isBlank()) {
                throw new IllegalStateException("alert emails need all three timeouts: set connectiontimeout, "
                        + "timeout and writetimeout under spring.mail.properties for the protocol in use");
            }
        }
    }
}
