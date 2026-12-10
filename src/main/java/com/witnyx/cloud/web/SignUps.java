package com.witnyx.cloud.web;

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
import java.util.Objects;
import java.util.UUID;

/**
 * Makes a workspace for a person who signed up (plan M7, ruling M7-1), through {@code witnyx_sign_up}, the fifth
 * way past row-level security: the tenant does not exist until the function makes it. One call makes the tenant's
 * evidence chain, the tenant, the person, their sign-in link and the two acceptances, under a lock that every
 * sign-up takes, so the caps hold however many people sign up at once.
 *
 * <p>Each call runs in a short transaction of its own, at {@code READ COMMITTED}, never inside a tenant's scope, as
 * {@link LoginLinks} does: the function takes its lock and then counts, and only at that level does the count see the
 * sign-up that held the lock before it. Once a workspace is made, the same transaction reads when the person's link was
 * made, through {@link LoginLinks#linkedAt}, so the session can start with it. The transaction has committed when this
 * returns, so whatever the caller does next, such as sending the owner's notice, cannot undo the sign-up.
 */
@Repository
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public class SignUps {

    private final JdbcClient jdbc;
    private final LoginLinks links;
    private final TransactionTemplate transactions;

    public SignUps(JdbcClient jdbc, LoginLinks links, PlatformTransactionManager transactionManager) {
        this.jdbc = jdbc;
        this.links = links;
        this.transactions = new TransactionTemplate(transactionManager);
        this.transactions.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        this.transactions.setIsolationLevel(TransactionDefinition.ISOLATION_READ_COMMITTED);
    }

    /** What a sign-up did. */
    public enum Outcome {
        /** The workspace, the person and the link exist; the acceptances are recorded. */
        CREATED("created"),
        /** {@code max-workspaces} tenants exist already. */
        FULL("full"),
        /** {@code max-per-day} workspaces signed up in the last 24 hours. */
        DAILY_LIMIT("daily-limit"),
        /** The provider account is linked to someone already. */
        ALREADY_LINKED("already-linked"),
        /** A person without a link has the address: signing in again links them. */
        INVITED("invited");

        private final String wireName;

        Outcome(String wireName) {
            this.wireName = wireName;
        }

        static Outcome of(String wireName) {
            for (Outcome outcome : values()) {
                if (outcome.wireName.equals(wireName)) {
                    return outcome;
                }
            }
            throw new IllegalStateException("witnyx_sign_up answered an outcome this code does not know");
        }
    }

    /**
     * What a sign-up did, and for {@link Outcome#CREATED} the new person, their tenant and when their link was made, as
     * the database keeps it; null otherwise.
     */
    public record Result(Outcome outcome, @Nullable WebUser user, @Nullable Instant linkedAt) {
    }

    /**
     * Makes the workspace, or says why not.
     *
     * @param pending       the verified sign-in that offered the sign-up
     * @param displayName   the person's name, already checked (1 to 200 characters of plain text)
     * @param workspaceName the workspace's name, already checked (1 to 200 characters of plain text)
     * @param termsVersion  the version of the beta terms the person accepted
     * @param dpaVersion    the version of the processing agreement the person accepted
     * @param at            when, to the millisecond: the time of every row it writes
     * @param maxWorkspaces the most tenants that may exist, the owner's own included
     * @param maxPerDay     the most sign-ups in any 24 hours
     */
    public Result signUp(PendingSignUp pending, String displayName, String workspaceName, String termsVersion,
                         String dpaVersion, Instant at, int maxWorkspaces, int maxPerDay) {
        Objects.requireNonNull(pending, "pending");
        Objects.requireNonNull(at, "at");
        return transactions.execute(status -> {
            Row row = jdbc.sql("""
                            SELECT s.outcome, s.identity_id, s.tenant_id
                            FROM witnyx_sign_up(?, ?, ?, ?, ?, ?, ?, ?, ?, ?) s""")
                    .params(pending.issuer(), pending.subject(), pending.email(), displayName, workspaceName,
                            termsVersion, dpaVersion, OffsetDateTime.ofInstant(at, ZoneOffset.UTC), maxWorkspaces,
                            maxPerDay)
                    .query((rs, n) -> new Row(rs.getString("outcome"), rs.getObject("identity_id", UUID.class),
                            rs.getObject("tenant_id", UUID.class)))
                    .single();
            Outcome outcome = Outcome.of(row.outcome());
            if (outcome != Outcome.CREATED) {
                return new Result(outcome, null, null);
            }
            WebUser user = new WebUser(Objects.requireNonNull(row.identity(), "identity"),
                    Objects.requireNonNull(row.tenant(), "tenant"));
            Instant linkedAt = links.linkedAt(user.tenant(), user.identity())
                    .orElseThrow(() -> new IllegalStateException("the new sign-in link was not found"));
            return new Result(outcome, user, linkedAt);
        });
    }

    private record Row(String outcome, @Nullable UUID identity, @Nullable UUID tenant) {
    }
}
