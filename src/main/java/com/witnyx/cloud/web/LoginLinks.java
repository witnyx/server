package com.witnyx.cloud.web;

import com.witnyx.cloud.tenant.TenantScope;
import org.jspecify.annotations.Nullable;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * Finds the person a sign-in belongs to (plan C5A, ruling 9), through {@code witnyx_login}, the one way past
 * row-level security that sign-in adds: the tenant is not known until the link is found. A provider account
 * (issuer and subject) already linked finds its person; otherwise a verified email address that exactly one
 * invited person without a link has links the account to them.
 *
 * <p>Each call runs in a short transaction of its own, at {@code READ COMMITTED}, never inside a tenant's scope
 * (amendment A10): the function reads again after its insert, and two first sign-ins for one person race on the
 * insert. Once the function has found the person, the same transaction reads when their link was made, in their
 * tenant's scope (plan C5B1, ruling 10 and amendment A13): the function itself is not changed. A session keeps that
 * time, and {@link SessionCheck} ends it when the person's link is gone or was made again.
 */
@Repository
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public class LoginLinks {

    /** The longest issuer {@code identity_logins} holds. */
    static final int MAX_ISSUER = 1024;
    /** The longest subject {@code identity_logins} holds, as OIDC Core allows. */
    static final int MAX_SUBJECT = 255;

    private final JdbcClient jdbc;
    private final TenantScope scope;
    private final TransactionTemplate transactions;

    public LoginLinks(JdbcClient jdbc, TenantScope scope, PlatformTransactionManager transactionManager) {
        this.jdbc = jdbc;
        this.scope = scope;
        this.transactions = new TransactionTemplate(transactionManager);
        this.transactions.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        this.transactions.setIsolationLevel(TransactionDefinition.ISOLATION_READ_COMMITTED);
    }

    /**
     * The person behind the provider account, linking it first when this is their first sign-in.
     *
     * @param issuer        the provider's issuer, as the ID token names it
     * @param subject       the account's subject at the provider
     * @param verifiedEmail the account's email address, only when the provider says it is verified; null otherwise.
     *                      The function cannot check this, so it trusts this caller (amendment A32).
     * @param at            when the link is made, if it is
     * @return the person, or empty when no one is linked: not invited, or invited more than once
     * @throws IllegalArgumentException for an issuer that is not 1 to 1024 characters or a subject that is not 1 to
     *                                  255
     */
    public Optional<WebUser> link(String issuer, String subject, @Nullable String verifiedEmail, Instant at) {
        return Optional.ofNullable(lookUp(issuer, subject, verifiedEmail, at).user());
    }

    /**
     * As {@link #link}, and why no one was linked: the sign-in's log line says which (amendment A22). For a person
     * found, it also reads when their link was made, in the same transaction.
     *
     * @throws IllegalArgumentException as {@link #link}
     * @throws IllegalStateException    when the link the function found is gone before it is read again, which only
     *                                  an unlink at that very moment does
     */
    public Lookup lookUp(String issuer, String subject, @Nullable String verifiedEmail, Instant at) {
        Objects.requireNonNull(at, "at");
        if (issuer == null || issuer.isEmpty() || issuer.length() > MAX_ISSUER
                || subject == null || subject.isEmpty() || subject.length() > MAX_SUBJECT) {
            throw new IllegalArgumentException("issuer must be 1 to 1024 characters and subject 1 to 255");
        }
        return transactions.execute(status -> {
            List<Row> rows = jdbc.sql("""
                            SELECT l.identity_id, l.tenant_id FROM witnyx_login(?, ?, ?::text, ?) l""")
                    .params(issuer, subject, verifiedEmail, OffsetDateTime.ofInstant(at, ZoneOffset.UTC))
                    .query((rs, n) -> new Row(rs.getObject("identity_id", UUID.class),
                            rs.getObject("tenant_id", UUID.class)))
                    .list();
            if (rows.isEmpty()) {
                return new Lookup(null, false, null);
            }
            Row row = rows.getFirst();
            if (row.identity() == null || row.tenant() == null) {
                return new Lookup(null, true, null);
            }
            Instant linkedAt = linkedAt(row.tenant(), row.identity())
                    .orElseThrow(() -> new IllegalStateException("the sign-in link was removed while it was read"));
            return new Lookup(new WebUser(row.identity(), row.tenant()), false, linkedAt);
        });
    }

    /**
     * When the person's sign-in link was made, as the database keeps it (to the microsecond), read in the
     * tenant's scope with the person in one query: empty when the person no longer exists or has no link. It
     * joins a transaction that is already open, as {@link TenantScope} does.
     */
    public Optional<Instant> linkedAt(UUID tenant, UUID identity) {
        Objects.requireNonNull(tenant, "tenant");
        Objects.requireNonNull(identity, "identity");
        return scope.call(tenant, () -> jdbc.sql("""
                        SELECT l.linked_at FROM identities i
                        JOIN identity_logins l ON l.identity_id = i.id AND l.tenant_id = i.tenant_id
                        WHERE i.tenant_id = ? AND i.id = ?""")
                .params(tenant, identity)
                .query((rs, n) -> rs.getObject("linked_at", OffsetDateTime.class).toInstant())
                .optional());
    }

    /**
     * What a sign-in found.
     *
     * @param user                the person, or null when no one is linked
     * @param invitedMoreThanOnce true when no one is linked because more than one person without a link has the
     *                            address
     * @param linkedAt            when the person's link was made, as the database keeps it; null when no one is
     *                            linked
     */
    public record Lookup(@Nullable WebUser user, boolean invitedMoreThanOnce, @Nullable Instant linkedAt) {
    }

    private record Row(@Nullable UUID identity, @Nullable UUID tenant) {
    }
}
