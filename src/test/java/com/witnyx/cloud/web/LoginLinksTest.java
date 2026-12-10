package com.witnyx.cloud.web;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.tenant.IdentityDirectory;
import com.witnyx.cloud.tenant.TenantDirectory;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.annotation.Autowired;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * {@link LoginLinks} and the function {@code witnyx_login} behind it (plan C5A, ruling 9 and amendments A10,
 * A22 and A32), against the database: a link is found by the provider account, made once by a verified printable
 * ASCII email address that exactly one person without a link has, and never otherwise. A person found comes with
 * when their link was made, as the database keeps it (plan C5B1, ruling 10 and amendment A13). Every test uses an
 * issuer and addresses of its own.
 */
class LoginLinksTest extends DatabaseTest {

    private static final Instant AT = Instant.parse("2026-11-18T09:30:00.123Z");

    @Autowired
    LoginLinks links;

    @Autowired
    TenantDirectory directory;

    @Autowired
    IdentityDirectory identities;

    private static String issuer() {
        return "https://idp.example.com/realms/" + UUID.randomUUID();
    }

    private static String email() {
        return "person-" + UUID.randomUUID() + "@example.com";
    }

    private UUID tenant() {
        return directory.createTenant("Login links " + UUID.randomUUID()).id();
    }

    private UUID person(UUID tenant, String email) {
        return UUID.fromString(identities.create(tenant, "Login Person", email).substring("user:".length()));
    }

    private static List<Map<String, Object>> linksOf(UUID identity) {
        return ownerJdbc().sql("""
                        SELECT tenant_id, issuer, subject,
                               to_char(linked_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS linked_at
                        FROM identity_logins WHERE identity_id = ?""")
                .param(identity).query().listOfRows();
    }

    @Test
    void theFirstSignInLinksTheOnePersonWithTheVerifiedEmailAndLaterOnesFindTheLinkBySubject() {
        UUID tenant = tenant();
        String email = email();
        UUID identity = person(tenant, email);
        String issuer = issuer();

        Optional<WebUser> first = links.link(issuer, "subject-1", email, AT);
        Optional<WebUser> later = links.link(issuer, "subject-1", null, AT.plus(Duration.ofDays(1)));

        assertThat(first).contains(new WebUser(identity, tenant));
        assertThat(later).contains(new WebUser(identity, tenant));
        assertThat(linksOf(identity)).singleElement().satisfies(row -> assertThat(row)
                .containsEntry("tenant_id", tenant).containsEntry("issuer", issuer)
                .containsEntry("subject", "subject-1")
                .containsEntry("linked_at", AT.toString()));
    }

    /**
     * Plan C5B1, amendment A13: the lookup reads the link's time back from the database, which keeps microseconds,
     * so a time with nanosecond digits comes back as stored; a later sign-in gets the first one's time.
     */
    @Test
    void aFoundPersonComesWithTheTimeTheirLinkWasMadeAsTheDatabaseKeepsIt() {
        UUID tenant = tenant();
        String email = email();
        UUID identity = person(tenant, email);
        String issuer = issuer();
        Instant withNanos = Instant.parse("2026-11-18T09:30:00.123456789Z");

        LoginLinks.Lookup first = links.lookUp(issuer, "subject", email, withNanos);
        LoginLinks.Lookup later = links.lookUp(issuer, "subject", null, withNanos.plus(Duration.ofDays(1)));

        Instant stored = ownerJdbc().sql("SELECT linked_at FROM identity_logins WHERE identity_id = ?")
                .param(identity).query(OffsetDateTime.class).single().toInstant();
        assertThat(stored.getNano() % 1_000).isZero();
        assertThat(Duration.between(withNanos, stored).abs()).isLessThan(Duration.ofNanos(1_000));
        assertThat(first).isEqualTo(new LoginLinks.Lookup(new WebUser(identity, tenant), false, stored));
        assertThat(later).isEqualTo(first);
        assertThat(links.linkedAt(tenant, identity)).contains(stored);
    }

    /**
     * Plan C5B1, ruling 10: the link's time, read in the tenant's scope, is there only while the person has a link:
     * not before the first sign-in, not after an unlink until the next one, not after an erasure, and never for
     * another tenant.
     */
    @Test
    void theLinksTimeIsThereOnlyWhileThePersonHasALink() {
        UUID tenant = tenant();
        String email = email();
        UUID identity = person(tenant, email);
        String actor = "user:" + identity;

        Optional<Instant> invited = links.linkedAt(tenant, identity);
        links.link(issuer(), "first-account", email, AT);
        Optional<Instant> linked = links.linkedAt(tenant, identity);
        Optional<Instant> otherTenant = links.linkedAt(tenant(), identity);
        identities.unlink(tenant, actor);
        Optional<Instant> unlinked = links.linkedAt(tenant, identity);
        links.link(issuer(), "second-account", email, AT.plus(Duration.ofMinutes(1)));
        Optional<Instant> linkedAgain = links.linkedAt(tenant, identity);
        identities.erase(tenant, actor);
        Optional<Instant> erased = links.linkedAt(tenant, identity);

        assertThat(invited).isEmpty();
        assertThat(linked).contains(AT);
        assertThat(otherTenant).isEmpty();
        assertThat(unlinked).isEmpty();
        assertThat(linkedAgain).contains(AT.plus(Duration.ofMinutes(1)));
        assertThat(erased).isEmpty();
    }

    @Test
    void theAddressesAreComparedIgnoringTheCaseOfTheirAsciiLetters() {
        UUID tenant = tenant();
        String local = "Mixed.Case-" + UUID.randomUUID();
        UUID identity = person(tenant, local + "@Example.COM");

        assertThat(links.link(issuer(), "subject", local.toLowerCase() + "@example.com", AT))
                .contains(new WebUser(identity, tenant));
    }

    @Test
    void noEmailLinksNoOneButAnExistingLinkIsStillFound() {
        UUID tenant = tenant();
        String email = email();
        UUID identity = person(tenant, email);
        String issuer = issuer();

        assertThat(links.link(issuer, "subject", null, AT)).isEmpty();
        assertThat(linksOf(identity)).isEmpty();
        assertThat(links.link(issuer, "subject", email, AT)).contains(new WebUser(identity, tenant));
        assertThat(links.link(issuer, "subject", null, AT)).contains(new WebUser(identity, tenant));
    }

    /**
     * Amendment A22: both addresses must be printable ASCII, or no one is linked. A person's address may hold a
     * letter outside ASCII, but never a control or format character ({@code IdentityDirectory} refuses those).
     */
    @ParameterizedTest
    @MethodSource("notPrintableAscii")
    void anAddressThatIsNotPrintableAsciiLinksNoOne(String local, boolean aPersonMayHaveIt) {
        UUID tenant = tenant();
        String unique = "-" + UUID.randomUUID() + "@example.com";
        String issuer = issuer();
        String nonAscii = local + unique;
        UUID asciiTwin = person(tenant, local.replaceAll("[^ -~]", "i") + unique);

        assertThat(links.link(issuer, "subject-a", nonAscii, AT)).isEmpty();
        assertThat(linksOf(asciiTwin)).isEmpty();
        if (aPersonMayHaveIt) {
            UUID invited = person(tenant(), nonAscii);
            assertThat(links.link(issuer, "subject-b", nonAscii, AT)).isEmpty();
            assertThat(linksOf(invited)).isEmpty();
        }
    }

    static Stream<Arguments> notPrintableAscii() {
        return Stream.of(
                Arguments.of("jos" + (char) 0xE9, true),
                Arguments.of((char) 0x130 + "nci", true),
                Arguments.of("tab" + (char) 0x09 + "bed", false),
                Arguments.of("zero" + (char) 0x200B + "width", false));
    }

    @Test
    void anAddressOfPeopleInTwoTenantsLinksNoOneAndSaysWhy() {
        String email = email();
        UUID first = person(tenant(), email);
        UUID second = person(tenant(), email.toUpperCase());

        LoginLinks.Lookup lookup = links.lookUp(issuer(), "subject", email, AT);

        assertThat(lookup).isEqualTo(new LoginLinks.Lookup(null, true, null));
        assertThat(linksOf(first)).isEmpty();
        assertThat(linksOf(second)).isEmpty();
    }

    @Test
    void anAddressNoOneHasLinksNoOneAndIsNotInvited() {
        assertThat(links.lookUp(issuer(), "subject", email(), AT)).isEqualTo(new LoginLinks.Lookup(null, false, null));
    }

    @Test
    void aLinkedPersonIsNotTakenByASecondAccountWithTheSameAddress() {
        UUID tenant = tenant();
        String email = email();
        UUID identity = person(tenant, email);
        String issuer = issuer();
        links.link(issuer, "first-account", email, AT);

        assertThat(links.lookUp(issuer, "second-account", email, AT))
                .isEqualTo(new LoginLinks.Lookup(null, false, null));
        assertThat(links.lookUp(issuer(), "first-account", email, AT))
                .isEqualTo(new LoginLinks.Lookup(null, false, null));
        assertThat(linksOf(identity)).extracting(row -> row.get("subject")).containsExactly("first-account");
    }

    /** A person already linked does not count: the one invitation still open is linked. */
    @Test
    void onlyPeopleWithoutALinkCount() {
        String email = email();
        UUID linkedTenant = tenant();
        UUID linked = person(linkedTenant, email);
        String issuer = issuer();
        links.link(issuer, "first-account", email, AT);
        UUID openTenant = tenant();
        UUID open = person(openTenant, email);

        assertThat(links.link(issuer, "second-account", email, AT)).contains(new WebUser(open, openTenant));
        assertThat(links.link(issuer, "first-account", email, AT)).contains(new WebUser(linked, linkedTenant));
    }

    /**
     * Amendment A10: two first sign-ins with different accounts race for one person. The first holds its new link
     * uncommitted; the second blocks on it, and once the first commits it finds no link of its own account.
     */
    @Test
    void ofTwoConcurrentFirstSignInsForOnePersonExactlyOneGetsTheLink() throws Exception {
        UUID tenant = tenant();
        String email = email();
        UUID identity = person(tenant, email);
        String issuer = issuer();

        try (Connection first = DriverManager.getConnection(POSTGRES.getJdbcUrl(), APP_ROLE, APP_PASSWORD)) {
            first.setAutoCommit(false);
            assertThat(call(first, issuer, "first-account", email)).isEqualTo(identity);
            CompletableFuture<Optional<WebUser>> second =
                    CompletableFuture.supplyAsync(() -> links.link(issuer, "second-account", email, AT));
            awaitOneSessionWaitingForALock(second);
            first.commit();

            assertThat(second.get(30, TimeUnit.SECONDS)).isEmpty();
        }
        assertThat(linksOf(identity)).extracting(row -> row.get("subject")).containsExactly("first-account");
    }

    @Test
    void erasingThePersonDeletesTheirLink() {
        UUID tenant = tenant();
        String email = email();
        UUID identity = person(tenant, email);
        String issuer = issuer();
        links.link(issuer, "subject", email, AT);

        assertThat(identities.erase(tenant, "user:" + identity)).isTrue();

        assertThat(linksOf(identity)).isEmpty();
        assertThat(links.link(issuer, "subject", email, AT)).isEmpty();
    }

    @Test
    void anIssuerOrSubjectOutsideTheSizeLimitsIsRefusedBeforeTheDatabase() {
        String issuer = issuer();

        for (String[] pair : List.of(new String[] {"", "subject"}, new String[] {"x".repeat(1025), "subject"},
                new String[] {issuer, ""}, new String[] {issuer, "s".repeat(256)})) {
            assertThatThrownBy(() -> links.link(pair[0], pair[1], email(), AT))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("issuer must be 1 to 1024 characters and subject 1 to 255");
        }
        assertThat(links.link("x".repeat(1024), "s".repeat(255), email(), AT)).isEmpty();
    }

    private static UUID call(Connection connection, String issuer, String subject, String email) throws Exception {
        try (PreparedStatement call = connection.prepareStatement(
                "SELECT identity_id FROM witnyx_login(?, ?, ?, ?)")) {
            call.setString(1, issuer);
            call.setString(2, subject);
            call.setString(3, email);
            call.setObject(4, OffsetDateTime.ofInstant(AT, ZoneOffset.UTC));
            try (ResultSet row = call.executeQuery()) {
                assertThat(row.next()).isTrue();
                return row.getObject(1, UUID.class);
            }
        }
    }

    /** Waits, without sleeping, until one session of the application role waits for a lock. */
    private static void awaitOneSessionWaitingForALock(CompletableFuture<?> waiter) {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
        while (ownerJdbc().sql("""
                        SELECT count(*) FROM pg_stat_activity WHERE usename = ? AND wait_event_type = 'Lock'""")
                .param(APP_ROLE).query(Long.class).single() == 0) {
            assertThat(waiter).as("the second sign-in ended before it waited").isNotDone();
            assertThat(System.nanoTime()).as("the second sign-in never waited").isLessThan(deadline);
            Thread.onSpinWait();
        }
    }
}
