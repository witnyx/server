package com.witnyx.cloud.summary;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.tenant.IdentityDirectory;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantScope;
import com.witnyx.cloud.testing.MutableClock;
import com.witnyx.cloud.web.LoginLinks;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Who gets the monthly summary (plan C5B2, ruling 4, interface 3), through {@link SummaryRecipients}. */
class SummaryRecipientsTest extends DatabaseTest {

    @Autowired
    SummaryRecipients recipients;

    @Autowired
    TenantDirectory directory;

    @Autowired
    IdentityDirectory identities;

    @Autowired
    TenantScope scope;

    @Autowired
    MutableClock clock;

    @Autowired
    LoginLinks links;

    /** A tenant of its own. */
    private final class Tenant {
        final UUID id = directory.createTenant("Summary recipients " + UUID.randomUUID()).id();

        String person(String name) {
            return identities.create(id, name + " Example", "person-" + UUID.randomUUID() + "@example.com");
        }

        int rows() {
            return ownerJdbc().sql("SELECT count(*) FROM summary_recipients WHERE tenant_id = ?")
                    .param(id).query(Integer.class).single();
        }
    }

    @BeforeEach
    void startTheClock() {
        clock.set(TEST_START);
    }

    @Test
    void nobodyIsARecipientUntilNamed() {
        Tenant tenant = new Tenant();
        String dana = tenant.person("Dana");

        assertThat(recipients.list(tenant.id)).isEmpty();
        assertThat(recipients.isRecipient(tenant.id, dana)).isFalse();
    }

    @Test
    void theListHoldsEachNamedPersonOnceSorted() {
        Tenant tenant = new Tenant();
        String dana = tenant.person("Dana");
        String erik = tenant.person("Erik");
        String fatima = tenant.person("Fatima");
        tenant.person("Gustav");

        recipients.add(tenant.id, fatima);
        recipients.add(tenant.id, dana);
        recipients.add(tenant.id, erik);
        recipients.add(tenant.id, dana);

        assertThat(recipients.list(tenant.id)).isEqualTo(sorted(dana, erik, fatima));
        assertThat(tenant.rows()).isEqualTo(3);
    }

    /** The row's time comes from the injected clock, to the millisecond; adding again keeps the first one. */
    @Test
    void addingTwiceIsNoErrorAndKeepsTheFirstRow() {
        Tenant tenant = new Tenant();
        String dana = tenant.person("Dana");
        clock.set(Instant.parse("2026-12-01T06:05:00.123456Z"));
        recipients.add(tenant.id, dana);
        clock.set(Instant.parse("2026-12-02T06:05:00Z"));

        recipients.add(tenant.id, dana);

        assertThat(tenant.rows()).isOne();
        assertThat(ownerJdbc().sql("SELECT created_at FROM summary_recipients WHERE tenant_id = ?")
                .param(tenant.id).query(OffsetDateTime.class).single().toInstant())
                .isEqualTo(Instant.parse("2026-12-01T06:05:00.123Z"));
    }

    @Test
    void removeTakesThePersonOffOnce() {
        Tenant tenant = new Tenant();
        String dana = tenant.person("Dana");
        String erik = tenant.person("Erik");
        recipients.add(tenant.id, dana);
        recipients.add(tenant.id, erik);

        assertThat(recipients.remove(tenant.id, dana)).isTrue();
        assertThat(recipients.isRecipient(tenant.id, dana)).isFalse();
        assertThat(recipients.list(tenant.id)).containsExactly(erik);
        assertThat(recipients.remove(tenant.id, dana)).isFalse();
        for (String actor : List.of("system", "user:" + UUID.randomUUID(), erik.toUpperCase(), "user:not-an-id")) {
            assertThat(recipients.remove(tenant.id, actor)).as(actor).isFalse();
        }
        assertThat(tenant.rows()).isOne();
    }

    /** The foreign key cascades: the evidence keeps the actor, the recipient row goes with the person. */
    @Test
    void erasingAPersonRemovesTheirRow() {
        Tenant tenant = new Tenant();
        String dana = tenant.person("Dana");
        String erik = tenant.person("Erik");
        recipients.add(tenant.id, dana);
        recipients.add(tenant.id, erik);

        assertThat(identities.erase(tenant.id, dana)).isTrue();

        assertThat(recipients.list(tenant.id)).containsExactly(erik);
        assertThat(recipients.isRecipient(tenant.id, dana)).isFalse();
        assertThat(recipients.remove(tenant.id, dana)).isFalse();
        assertThat(tenant.rows()).isOne();
    }

    /** Unlinking ends only the person's sign-in; they stay a recipient, as with alerts (ruling 4). */
    @Test
    void anUnlinkedPersonStaysARecipient() {
        Tenant tenant = new Tenant();
        String email = "summary-unlink-" + UUID.randomUUID() + "@example.com";
        String dana = identities.create(tenant.id, "Dana Example", email);
        assertThat(links.link("https://idp.example.com", "summary-" + UUID.randomUUID(), email, TEST_START))
                .isPresent();
        recipients.add(tenant.id, dana);

        assertThat(identities.unlink(tenant.id, dana)).isTrue();

        assertThat(recipients.isRecipient(tenant.id, dana)).isTrue();
        assertThat(recipients.list(tenant.id)).containsExactly(dana);
    }

    @Test
    void anUnknownTenantOrPersonIsRefusedWithFixedTextAndNothingIsWritten() {
        Tenant tenant = new Tenant();
        Tenant other = new Tenant();
        String dana = tenant.person("Dana");
        String theirs = other.person("Erik");
        String erased = tenant.person("Gone");
        identities.erase(tenant.id, erased);

        assertThatThrownBy(() -> recipients.add(UUID.randomUUID(), dana))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("unknown tenant");
        assertThatThrownBy(() -> recipients.list(UUID.randomUUID()))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("unknown tenant");
        for (String actor : List.of(theirs, erased, "system", "user:" + UUID.randomUUID(), dana.toUpperCase(),
                "Dana <dana@example.com>", "user:not-an-id")) {
            assertThatThrownBy(() -> recipients.add(tenant.id, actor))
                    .isInstanceOf(IllegalArgumentException.class).hasMessage("unknown identity");
        }
        assertThat(tenant.rows()).isZero();
        assertThat(other.rows()).isZero();
    }

    @Test
    void anotherTenantsRecipientsAreInvisible() {
        Tenant mine = new Tenant();
        Tenant theirs = new Tenant();
        String erik = theirs.person("Erik");
        recipients.add(theirs.id, erik);

        assertThat(recipients.list(mine.id)).isEmpty();
        assertThat(recipients.isRecipient(mine.id, erik)).isFalse();
        assertThat(recipients.remove(mine.id, erik)).isFalse();
        assertThat(recipients.list(theirs.id)).containsExactly(erik);
        assertThat(recipients.isRecipient(theirs.id, erik)).isTrue();
    }

    @Test
    void isRecipientIsFalseForAnErasedPersonOrAnythingElse() {
        Tenant tenant = new Tenant();
        String gone = tenant.person("Gone");
        recipients.add(tenant.id, gone);
        identities.erase(tenant.id, gone);

        for (String actor : List.of(gone, "system", "user:" + UUID.randomUUID(), "Gone <gone@example.com>",
                "user:not-an-id")) {
            assertThat(recipients.isRecipient(tenant.id, actor)).as(actor).isFalse();
        }
        assertThat(recipients.isRecipient(UUID.randomUUID(), gone)).isFalse();
    }

    /** Interface 3: each method opens its own scope, and so joins a caller's scope of the same tenant. */
    @Test
    void theMethodsJoinTheCallersScopeOfTheSameTenant() {
        Tenant tenant = new Tenant();
        String dana = tenant.person("Dana");

        List<String> listed = scope.call(tenant.id, () -> {
            recipients.add(tenant.id, dana);
            return recipients.list(tenant.id);
        });

        assertThat(listed).containsExactly(dana);
        assertThatThrownBy(() -> scope.run(new Tenant().id, () -> recipients.isRecipient(tenant.id, dana)))
                .isInstanceOf(IllegalStateException.class);
    }

    private static List<String> sorted(String... actors) {
        return List.of(actors).stream().sorted().toList();
    }
}
