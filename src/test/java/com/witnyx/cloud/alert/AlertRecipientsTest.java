package com.witnyx.cloud.alert;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.tenant.IdentityDirectory;
import com.witnyx.cloud.tenant.TenantDirectory;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Who gets alerts (ruling 9), through {@link AlertRecipients} as the application role. */
class AlertRecipientsTest extends DatabaseTest {

    @Autowired
    AlertRecipients recipients;

    @Autowired
    TenantDirectory directory;

    @Autowired
    IdentityDirectory identities;

    /** A tenant with two services. */
    private final class Tenant {
        final UUID id = directory.createTenant("Alert recipients " + UUID.randomUUID()).id();
        final UUID shop = directory.createService(id, "shop-api").id();
        final UUID billing = directory.createService(id, "billing").id();

        String person(String name) {
            return identities.create(id, name + " Example", "person-" + UUID.randomUUID() + "@example.com");
        }

        int rows() {
            return ownerJdbc().sql("SELECT count(*) FROM alert_recipients WHERE tenant_id = ?")
                    .param(id).query(Integer.class).single();
        }
    }

    @Test
    void aServiceHasItsOwnRecipientsAndThoseForAllServices() {
        Tenant tenant = new Tenant();
        String dana = tenant.person("Dana");
        String erik = tenant.person("Erik");
        String fatima = tenant.person("Fatima");

        recipients.add(tenant.id, dana, tenant.shop);
        recipients.add(tenant.id, erik, null);
        recipients.add(tenant.id, fatima, tenant.billing);

        assertThat(recipients.forService(tenant.id, tenant.shop)).isEqualTo(sorted(dana, erik));
        assertThat(recipients.forService(tenant.id, tenant.billing)).isEqualTo(sorted(erik, fatima));
    }

    @Test
    void addingTwiceChangesNothingAndAPersonIsListedOnce() {
        Tenant tenant = new Tenant();
        String dana = tenant.person("Dana");

        recipients.add(tenant.id, dana, tenant.shop);
        recipients.add(tenant.id, dana, tenant.shop);
        recipients.add(tenant.id, dana, null);
        recipients.add(tenant.id, dana, null);

        assertThat(tenant.rows()).isEqualTo(2);
        assertThat(recipients.forService(tenant.id, tenant.shop)).containsExactly(dana);
        assertThat(recipients.forService(tenant.id, tenant.billing)).containsExactly(dana);
    }

    @Test
    void removeTakesAwayOneRowOnly() {
        Tenant tenant = new Tenant();
        String dana = tenant.person("Dana");
        recipients.add(tenant.id, dana, tenant.shop);
        recipients.add(tenant.id, dana, null);

        assertThat(recipients.remove(tenant.id, dana, tenant.shop)).isTrue();
        assertThat(recipients.forService(tenant.id, tenant.shop)).containsExactly(dana);
        assertThat(recipients.remove(tenant.id, dana, tenant.shop)).isFalse();
        assertThat(recipients.remove(tenant.id, dana, null)).isTrue();
        assertThat(recipients.forService(tenant.id, tenant.shop)).isEmpty();
        assertThat(recipients.remove(tenant.id, dana, null)).isFalse();
        assertThat(recipients.remove(tenant.id, "system", null)).isFalse();
        assertThat(tenant.rows()).isZero();
    }

    /** The foreign key cascades: the evidence keeps the actor, the recipient rows go with the person. */
    @Test
    void erasingAPersonRemovesTheirRows() {
        Tenant tenant = new Tenant();
        String dana = tenant.person("Dana");
        String erik = tenant.person("Erik");
        recipients.add(tenant.id, dana, tenant.shop);
        recipients.add(tenant.id, dana, null);
        recipients.add(tenant.id, erik, null);

        assertThat(identities.erase(tenant.id, dana)).isTrue();

        assertThat(recipients.forService(tenant.id, tenant.shop)).containsExactly(erik);
        assertThat(tenant.rows()).isEqualTo(1);
        assertThat(recipients.remove(tenant.id, dana, null)).isFalse();
    }

    @Test
    void anUnknownTenantIdentityOrServiceIsRefusedWithFixedText() {
        Tenant tenant = new Tenant();
        Tenant other = new Tenant();
        String dana = tenant.person("Dana");
        String theirs = other.person("Erik");
        String erased = tenant.person("Gone");
        identities.erase(tenant.id, erased);

        assertThatThrownBy(() -> recipients.add(UUID.randomUUID(), dana, null))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("unknown tenant");
        for (String actor : List.of(theirs, erased, "system", "user:" + UUID.randomUUID(),
                dana.toUpperCase(), "Dana <dana@example.com>")) {
            assertThatThrownBy(() -> recipients.add(tenant.id, actor, null))
                    .isInstanceOf(IllegalArgumentException.class).hasMessage("unknown identity");
        }
        assertThatThrownBy(() -> recipients.add(tenant.id, dana, other.shop))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("unknown service");
        assertThatThrownBy(() -> recipients.add(tenant.id, dana, UUID.randomUUID()))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("unknown service");
        assertThat(tenant.rows()).isZero();
    }

    @Test
    void anotherTenantsRecipientsAreInvisible() {
        Tenant mine = new Tenant();
        Tenant theirs = new Tenant();
        String erik = theirs.person("Erik");
        recipients.add(theirs.id, erik, null);

        assertThat(recipients.forService(mine.id, theirs.shop)).isEmpty();
        assertThat(recipients.remove(mine.id, erik, null)).isFalse();
        assertThat(recipients.forService(theirs.id, theirs.shop)).containsExactly(erik);
    }

    /** Plan C5A, ruling 16: the web app's switch shows the person's own row and the row for every service apart. */
    @Test
    void isRecipientAnswersForTheServicesOwnRowAndIsRecipientForAllForTheRowForEveryService() {
        Tenant tenant = new Tenant();
        String dana = tenant.person("Dana");
        String erik = tenant.person("Erik");
        recipients.add(tenant.id, dana, tenant.shop);
        recipients.add(tenant.id, erik, null);

        assertThat(recipients.isRecipient(tenant.id, dana, tenant.shop)).isTrue();
        assertThat(recipients.isRecipient(tenant.id, dana, tenant.billing)).isFalse();
        assertThat(recipients.isRecipientForAll(tenant.id, dana)).isFalse();
        assertThat(recipients.isRecipient(tenant.id, erik, tenant.shop)).isFalse();
        assertThat(recipients.isRecipientForAll(tenant.id, erik)).isTrue();

        recipients.remove(tenant.id, dana, tenant.shop);
        recipients.add(tenant.id, dana, null);

        assertThat(recipients.isRecipient(tenant.id, dana, tenant.shop)).isFalse();
        assertThat(recipients.isRecipientForAll(tenant.id, dana)).isTrue();
    }

    @Test
    void isRecipientIsFalseForAnotherTenantsPersonAnErasedOneOrAnythingElse() {
        Tenant tenant = new Tenant();
        Tenant other = new Tenant();
        String erik = other.person("Erik");
        recipients.add(other.id, erik, other.shop);
        recipients.add(other.id, erik, null);
        String gone = tenant.person("Gone");
        recipients.add(tenant.id, gone, tenant.shop);
        recipients.add(tenant.id, gone, null);
        identities.erase(tenant.id, gone);

        for (String actor : List.of(erik, gone, "system", "user:" + UUID.randomUUID(), "Erik <erik@example.com>")) {
            assertThat(recipients.isRecipient(tenant.id, actor, tenant.shop)).as(actor).isFalse();
            assertThat(recipients.isRecipient(tenant.id, actor, other.shop)).as(actor).isFalse();
            assertThat(recipients.isRecipientForAll(tenant.id, actor)).as(actor).isFalse();
        }
        assertThat(recipients.isRecipient(other.id, erik, other.shop)).isTrue();
        assertThat(recipients.isRecipientForAll(other.id, erik)).isTrue();
    }

    private static List<String> sorted(String... actors) {
        return List.of(actors).stream().sorted().toList();
    }
}
