package com.witnyx.cloud.web;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.tenant.IdentityDirectory;
import com.witnyx.cloud.tenant.TenantDirectory;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Types;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * {@link SignUps} and the function {@code witnyx_sign_up} behind it (plan M7, rulings M7-1 and M7-2), against the
 * database: one call makes the chain, the tenant, the person, the link and both acceptances, or refuses and writes
 * nothing; the caps hold under the lock, also for two sign-ups racing for the last place. The table holds every
 * test's tenants, so each cap is set from the count read just before, and each daily window is a day no other test
 * uses.
 */
class SignUpsTest extends DatabaseTest {

    private static final String TERMS = "2026-12-01";
    private static final String DPA = "2026-12-01";
    private static final int NO_CAP = Integer.MAX_VALUE;

    @Autowired
    SignUps signUps;

    @Autowired
    LoginLinks links;

    @Autowired
    TenantDirectory directory;

    @Autowired
    IdentityDirectory identities;

    private static PendingSignUp pending(Instant at) {
        return new PendingSignUp("https://idp.example.com/realms/" + UUID.randomUUID(), "subject-" + UUID.randomUUID(),
                "person-" + UUID.randomUUID() + "@example.com", at);
    }

    private SignUps.Result signUp(PendingSignUp pending, Instant at, int maxWorkspaces, int maxPerDay) {
        return signUps.signUp(pending, "Dana Example", "Example workspace", TERMS, DPA, at, maxWorkspaces, maxPerDay);
    }

    private static long tenants() {
        return ownerJdbc().sql("SELECT count(*) FROM tenants").query(Long.class).single();
    }

    @Test
    void oneCallMakesTheChainTheTenantThePersonTheLinkAndBothAcceptances() {
        Instant at = Instant.parse("2031-01-05T10:00:00.123Z");
        PendingSignUp pending = pending(at);

        SignUps.Result result = signUp(pending, at, NO_CAP, NO_CAP);

        assertThat(result.outcome()).isEqualTo(SignUps.Outcome.CREATED);
        WebUser user = result.user();
        assertThat(user).isNotNull();
        assertThat(result.linkedAt()).isEqualTo(at);
        Map<String, Object> tenant = ownerJdbc().sql("""
                        SELECT t.name, c.kind, c.tenant_id = t.id AS own_chain, c.head_seq, t.created_at = ? AS at
                        FROM tenants t JOIN evidence_chains c ON c.id = t.evidence_chain_id WHERE t.id = ?""")
                .params(OffsetDateTime.ofInstant(at, ZoneOffset.UTC), user.tenant()).query().singleRow();
        assertThat(tenant).containsEntry("name", "Example workspace").containsEntry("kind", "tenant")
                .containsEntry("own_chain", true).containsEntry("head_seq", 0L).containsEntry("at", true);
        assertThat(identities.resolve(user.tenant(), user.actor())).hasValueSatisfying(person -> {
            assertThat(person.displayName()).isEqualTo("Dana Example");
            assertThat(person.email()).isEqualTo(pending.email());
            assertThat(person.createdAt()).isEqualTo(at);
        });
        assertThat(ownerJdbc().sql("""
                        SELECT document || ' ' || version || ' ' || accepted_by FROM document_acceptances
                        WHERE tenant_id = ? AND accepted_at = ? ORDER BY document""")
                .params(user.tenant(), OffsetDateTime.ofInstant(at, ZoneOffset.UTC)).query(String.class).list())
                .containsExactly("beta-terms " + TERMS + " " + user.actor(),
                        "processing-agreement " + DPA + " " + user.actor());
        assertThat(links.link(pending.issuer(), pending.subject(), null, at.plusSeconds(60))).hasValue(user);
    }

    @Test
    void anAccountThatIsLinkedAlreadyIsRefusedAndNothingIsWritten() {
        Instant at = Instant.parse("2031-01-06T10:00:00Z");
        PendingSignUp pending = pending(at);
        assertThat(signUp(pending, at, NO_CAP, NO_CAP).outcome()).isEqualTo(SignUps.Outcome.CREATED);
        long before = tenants();

        SignUps.Result again = signUp(new PendingSignUp(pending.issuer(), pending.subject(),
                "other-" + pending.email(), at), at, NO_CAP, NO_CAP);

        assertThat(again).isEqualTo(new SignUps.Result(SignUps.Outcome.ALREADY_LINKED, null, null));
        assertThat(tenants()).isEqualTo(before);
    }

    @Test
    void anInvitedAddressIsRefusedWhateverTheCaseOfItsLettersAndNothingIsWritten() {
        Instant at = Instant.parse("2031-01-07T10:00:00Z");
        UUID tenant = directory.createTenant("Inviting " + UUID.randomUUID()).id();
        String email = "Invited-" + UUID.randomUUID() + "@Example.com";
        identities.create(tenant, "Invited Person", email);
        long before = tenants();

        SignUps.Result result = signUp(new PendingSignUp("https://idp.example.com", "subject-" + UUID.randomUUID(),
                email.toLowerCase(java.util.Locale.ROOT), at), at, NO_CAP, NO_CAP);

        assertThat(result.outcome()).isEqualTo(SignUps.Outcome.INVITED);
        assertThat(tenants()).isEqualTo(before);
    }

    @Test
    void atTheWorkspaceCapItIsFullAndOneBelowItTheWorkspaceIsMade() {
        Instant at = Instant.parse("2031-01-08T10:00:00Z");
        long before = tenants();

        assertThat(signUp(pending(at), at, (int) before, NO_CAP).outcome()).isEqualTo(SignUps.Outcome.FULL);
        assertThat(tenants()).isEqualTo(before);
        assertThat(signUp(pending(at), at, (int) before + 1, NO_CAP).outcome()).isEqualTo(SignUps.Outcome.CREATED);
        assertThat(tenants()).isEqualTo(before + 1);
    }

    /** The window is the 24 hours up to the sign-up: the first two count at 23 hours, and the first no longer at 24. */
    @Test
    void theDailyLimitCountsTheSignUpsOfThe24HoursUpToTheSignUp() {
        Instant start = Instant.parse("2031-01-10T00:00:00Z");
        assertThat(signUp(pending(start), start, NO_CAP, 2).outcome()).isEqualTo(SignUps.Outcome.CREATED);
        Instant hourLater = start.plus(Duration.ofHours(1));
        assertThat(signUp(pending(hourLater), hourLater, NO_CAP, 2).outcome()).isEqualTo(SignUps.Outcome.CREATED);

        Instant before = start.plus(Duration.ofHours(23));
        assertThat(signUp(pending(before), before, NO_CAP, 2).outcome()).isEqualTo(SignUps.Outcome.DAILY_LIMIT);
        Instant dayLater = start.plus(Duration.ofHours(24));
        assertThat(signUp(pending(dayLater), dayLater, NO_CAP, 2).outcome()).isEqualTo(SignUps.Outcome.CREATED);
    }

    /**
     * Two sign-ups race for the last place. The first holds the lock with its workspace not yet committed; the second
     * waits for the lock, and once the first commits it counts that workspace and is refused.
     */
    @Test
    void ofTwoSignUpsForTheLastPlaceOnlyTheFirstGetsIt() throws Exception {
        Instant at = Instant.parse("2031-01-12T10:00:00Z");
        long before = tenants();
        int last = (int) before + 1;

        try (Connection first = DriverManager.getConnection(POSTGRES.getJdbcUrl(), APP_ROLE, APP_PASSWORD)) {
            first.setAutoCommit(false);
            assertThat(call(first, pending(at), at, last)).isEqualTo("created");
            CompletableFuture<SignUps.Result> second =
                    CompletableFuture.supplyAsync(() -> signUp(pending(at), at, last, NO_CAP));
            awaitOneSessionWaiting(second, "advisory");
            first.commit();

            assertThat(second.get(30, TimeUnit.SECONDS).outcome()).isEqualTo(SignUps.Outcome.FULL);
        }
        assertThat(tenants()).isEqualTo(before + 1);
    }

    /** A cap of 0 refuses every sign-up, and a refusal writes nothing. */
    @Test
    void aWorkspaceCapOfZeroRefusesEverySignUp() {
        Instant at = Instant.parse("2031-01-16T10:00:00Z");
        long before = tenants();

        assertThat(signUp(pending(at), at, 0, NO_CAP).outcome()).isEqualTo(SignUps.Outcome.FULL);
        assertThat(tenants()).isEqualTo(before);
    }

    @Test
    void aDailyCapOfZeroRefusesEverySignUp() {
        Instant at = Instant.parse("2031-01-17T10:00:00Z");
        long before = tenants();

        assertThat(signUp(pending(at), at, NO_CAP, 0).outcome()).isEqualTo(SignUps.Outcome.DAILY_LIMIT);
        assertThat(tenants()).isEqualTo(before);
    }

    /** A null cap would make a comparison unknown and let the sign-up through, so the function refuses it. */
    @Test
    void aMissingCapIsRefusedAndNothingIsWritten() throws Exception {
        Instant at = Instant.parse("2031-01-18T10:00:00Z");
        long before = tenants();
        try (Connection connection = DriverManager.getConnection(POSTGRES.getJdbcUrl(), APP_ROLE, APP_PASSWORD)) {
            connection.setAutoCommit(false);

            assertThatThrownBy(() -> call(connection, pending(at), at, null, NO_CAP))
                    .hasMessageContaining("witnyx_sign_up needs both caps");
            connection.rollback();
            assertThatThrownBy(() -> call(connection, pending(at), at, NO_CAP, null))
                    .hasMessageContaining("witnyx_sign_up needs both caps");
            connection.rollback();
        }
        assertThat(tenants()).isEqualTo(before);
    }

    /** A caught duplicate that names no constraint is not the race the function expects, so it must go on. */
    @Test
    void theRaceCatchFailsClosedOnAnUnnamedConstraint() {
        String body = ownerJdbc().sql("SELECT pg_get_functiondef('witnyx_sign_up'::regproc)").query(String.class)
                .single();

        assertThat(body).contains("IF v_constraint IS DISTINCT FROM 'identity_logins_one_per_account' THEN");
    }

    /**
     * A sign-in of the same account links it after the function's check and before its insert: the holder inserts the
     * link and keeps its transaction open, the sign-up reaches its own insert and waits on that row (not on the
     * advisory lock, which the holder never takes), and once the holder commits the sign-up answers already-linked and
     * leaves no tenant, person, chain or acceptance behind.
     */
    @Test
    void aSignInThatLinksTheAccountDuringTheSignUpMakesItAnswerAlreadyLinkedAndWritesNothing() throws Exception {
        Instant at = Instant.parse("2031-01-19T10:00:00Z");
        UUID other = directory.createTenant("Linking " + UUID.randomUUID()).id();
        String actor = identities.create(other, "Linking Person", "linking-" + UUID.randomUUID() + "@example.com");
        UUID person = UUID.fromString(actor.substring("user:".length()));
        PendingSignUp pending = pending(at);

        try (Connection holder = DriverManager.getConnection(POSTGRES.getJdbcUrl(), POSTGRES.getUsername(),
                POSTGRES.getPassword())) {
            holder.setAutoCommit(false);
            try (PreparedStatement link = holder.prepareStatement("""
                    INSERT INTO identity_logins (identity_id, tenant_id, issuer, subject, linked_at)
                    VALUES (?, ?, ?, ?, ?)""")) {
                link.setObject(1, person);
                link.setObject(2, other);
                link.setString(3, pending.issuer());
                link.setString(4, pending.subject());
                link.setObject(5, OffsetDateTime.ofInstant(at, ZoneOffset.UTC));
                assertThat(link.executeUpdate()).isOne();
            }
            Map<String, Long> before = counts();
            CompletableFuture<SignUps.Result> signUp =
                    CompletableFuture.supplyAsync(() -> signUp(pending, at, NO_CAP, NO_CAP));
            awaitOneSessionWaiting(signUp, "transactionid");
            holder.commit();

            assertThat(signUp.get(30, TimeUnit.SECONDS))
                    .isEqualTo(new SignUps.Result(SignUps.Outcome.ALREADY_LINKED, null, null));
            Map<String, Long> after = counts();
            assertThat(after.get("identity_logins")).isEqualTo(before.get("identity_logins") + 1);
            after.put("identity_logins", before.get("identity_logins"));
            assertThat(after).isEqualTo(before);
        }
    }

    private static Map<String, Long> counts() {
        Map<String, Long> counts = new java.util.TreeMap<>();
        for (String table : List.of("tenants", "identities", "identity_logins", "evidence_chains",
                "document_acceptances")) {
            counts.put(table, ownerJdbc().sql("SELECT count(*) FROM " + table).query(Long.class).single());
        }
        return counts;
    }

    @Test
    void theFunctionRunsOnlyAtReadCommitted() throws Exception {
        Instant at = Instant.parse("2031-01-13T10:00:00Z");
        try (Connection connection = DriverManager.getConnection(POSTGRES.getJdbcUrl(), APP_ROLE, APP_PASSWORD)) {
            connection.setAutoCommit(false);
            connection.setTransactionIsolation(Connection.TRANSACTION_REPEATABLE_READ);

            assertThatThrownBy(() -> call(connection, pending(at), at, NO_CAP))
                    .hasMessageContaining("witnyx_sign_up runs only at READ COMMITTED");
            connection.rollback();
        }
    }

    /** Spec section 6.4: erasing the person leaves the record of what they accepted, which names only user:<uuid>. */
    @Test
    void erasingThePersonLeavesTheAcceptances() {
        Instant at = Instant.parse("2031-01-14T10:00:00Z");
        WebUser user = signUp(pending(at), at, NO_CAP, NO_CAP).user();
        assertThat(user).isNotNull();

        assertThat(identities.erase(user.tenant(), user.actor())).isTrue();

        assertThat(ownerJdbc().sql("SELECT accepted_by FROM document_acceptances WHERE tenant_id = ?")
                .param(user.tenant()).query(String.class).list()).containsExactly(user.actor(), user.actor());
    }

    @Test
    void theFunctionWaitsForALockAtMostThirtySeconds() {
        List<String> settings = ownerJdbc().sql(
                        "SELECT unnest(proconfig) FROM pg_proc WHERE proname = 'witnyx_sign_up'")
                .query(String.class).list();

        assertThat(settings).contains("lock_timeout=30s");
    }

    @Test
    void onlyTheApplicationMayCallTheFunctionAndTheDefinerOwnsIt() {
        List<String> grantees = ownerJdbc().sql("""
                        SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END
                        FROM pg_proc p CROSS JOIN LATERAL aclexplode(p.proacl) a
                        WHERE p.proname = 'witnyx_sign_up' AND a.privilege_type = 'EXECUTE'""")
                .query(String.class).list();
        String owner = ownerJdbc().sql("""
                        SELECT pg_get_userbyid(proowner) FROM pg_proc
                        WHERE proname = 'witnyx_sign_up' AND prosecdef""")
                .query(String.class).single();

        assertThat(grantees).containsExactlyInAnyOrder("witnyx_definer", APP_ROLE);
        assertThat(owner).isEqualTo("witnyx_definer");
    }

    private static String call(Connection connection, PendingSignUp pending, Instant at, @Nullable Integer maxWorkspaces)
            throws Exception {
        return call(connection, pending, at, maxWorkspaces, NO_CAP);
    }

    private static String call(Connection connection, PendingSignUp pending, Instant at,
                               @Nullable Integer maxWorkspaces, @Nullable Integer maxPerDay) throws Exception {
        try (PreparedStatement call = connection.prepareStatement(
                "SELECT outcome FROM witnyx_sign_up(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")) {
            call.setString(1, pending.issuer());
            call.setString(2, pending.subject());
            call.setString(3, pending.email());
            call.setString(4, "Racing Person");
            call.setString(5, "Racing workspace");
            call.setString(6, TERMS);
            call.setString(7, DPA);
            call.setObject(8, OffsetDateTime.ofInstant(at, ZoneOffset.UTC));
            setCap(call, 9, maxWorkspaces);
            setCap(call, 10, maxPerDay);
            try (ResultSet row = call.executeQuery()) {
                assertThat(row.next()).isTrue();
                return row.getString(1);
            }
        }
    }

    private static void setCap(PreparedStatement call, int index, @Nullable Integer cap) throws Exception {
        if (cap == null) {
            call.setNull(index, Types.INTEGER);
        } else {
            call.setInt(index, cap);
        }
    }

    /**
     * Waits, without sleeping, until one session of the application role waits for the given kind of lock: the
     * advisory lock every sign-up takes, or {@code transactionid}, a row another transaction has not yet committed.
     */
    private static void awaitOneSessionWaiting(CompletableFuture<?> waiter, String lock) {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
        while (ownerJdbc().sql("""
                        SELECT count(*) FROM pg_stat_activity WHERE usename = ? AND wait_event_type = 'Lock'
                          AND wait_event = ?""")
                .param(APP_ROLE).param(lock).query(Long.class).single() == 0) {
            assertThat(waiter).as("the second sign-up ended before it waited").isNotDone();
            assertThat(System.nanoTime()).as("the second sign-up never waited").isLessThan(deadline);
            Thread.onSpinWait();
        }
    }
}
