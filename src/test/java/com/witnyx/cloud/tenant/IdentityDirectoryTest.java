package com.witnyx.cloud.tenant;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.evidence.ChainVerification;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.testing.MutableClock;
import com.witnyx.cloud.web.LoginLinks;
import com.witnyx.cloud.web.WebUser;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The identity table (spec section 6.4): a person is erased from it, never from the evidence. */
class IdentityDirectoryTest extends DatabaseTest {

    private static final String BAD_DISPLAY_NAME =
            "display name must be 1 to 200 characters, not blank, without control characters";
    private static final String BAD_EMAIL =
            "email must be at most 254 characters: one @, no white space, no control characters";

    @Autowired
    IdentityDirectory identities;

    @Autowired
    TenantDirectory directory;

    @Autowired
    EvidenceLog log;

    @Autowired
    TenantScope scope;

    @Autowired
    MutableClock clock;

    @Autowired
    LoginLinks links;

    @BeforeEach
    void resetClock() {
        clock.set(TEST_START);
    }

    private TenantInfo newTenant() {
        return directory.createTenant("Identity tenant " + UUID.randomUUID());
    }

    static Stream<String> badDisplayNames() {
        return TenantDirectoryTest.badNames();
    }

    @Test
    void createReturnsAUserActorThatResolvesToThePerson() {
        clock.set(Instant.parse("2026-11-20T12:00:00.987654Z"));
        TenantInfo tenant = newTenant();
        String name = "J" + (char) 0x00F6 + "rg M" + (char) 0x00FC + "ller";

        String actor = identities.create(tenant.id(), name, "joerg@example.com");

        assertThat(actor).matches("user:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
        assertThat(identities.resolve(tenant.id(), actor)).contains(new Identity(
                actor, tenant.id(), name, "joerg@example.com", Instant.parse("2026-11-20T12:00:00.987Z")));
    }

    @Test
    void toStringShowsNeitherTheNameNorTheEmail() {
        Identity identity = new Identity("user:x", UUID.randomUUID(), "Ada Lovelace", "ada@example.com", TEST_START);

        assertThat(identity.toString()).contains("user:x").doesNotContain("Ada").doesNotContain("ada@");
    }

    @Test
    void eraseDeletesThePersonOnce() {
        TenantInfo tenant = newTenant();
        String actor = identities.create(tenant.id(), "Ada Lovelace", "ada@example.com");

        assertThat(identities.erase(tenant.id(), actor)).isTrue();

        assertThat(identities.resolve(tenant.id(), actor)).isEmpty();
        assertThat(identities.erase(tenant.id(), actor)).isFalse();
    }

    /** The chain names the person only as the actor, so erasing the mapping changes no entry. */
    @Test
    void eraseLeavesTheTenantsEvidenceChainIntact() {
        TenantInfo tenant = newTenant();
        String actor = identities.create(tenant.id(), "Grace Hopper", "grace@example.com");
        scope.run(tenant.id(), () -> {
            log.append(tenant.evidenceChainId(), EvidenceType.SOURCE_SNAPSHOT, Map.of("n", 1), List.of(), actor);
            log.append(tenant.evidenceChainId(), EvidenceType.SOURCE_SNAPSHOT, Map.of("n", 2), List.of(), "system");
        });

        identities.erase(tenant.id(), actor);

        ChainVerification verification = scope.callInSnapshot(tenant.id(), () -> log.verify(tenant.evidenceChainId()));
        assertThat(verification.intact()).isTrue();
        assertThat(verification.entriesChecked()).isEqualTo(2);
        assertThat(scope.call(tenant.id(), () -> log.entries(tenant.evidenceChainId(), 1, 10)))
                .extracting(EvidenceEntry::actor)
                .containsExactly(actor, "system");
        assertThat(identities.resolve(tenant.id(), actor)).isEmpty();
    }

    @Test
    void anotherTenantCannotResolveOrEraseThePerson() {
        TenantInfo tenant = newTenant();
        TenantInfo other = newTenant();
        String actor = identities.create(tenant.id(), "Alan Turing", "alan@example.com");

        assertThat(identities.resolve(other.id(), actor)).isEmpty();
        assertThat(identities.erase(other.id(), actor)).isFalse();
        assertThat(identities.resolve(tenant.id(), actor)).isPresent();
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"system", "user:", "user:abc", "user:6F9619FF-8B86-D011-B42D-00C04FC964FF",
            "user:6f9619ff-8b86-d011-b42d-00c04fc964ff ", "6f9619ff-8b86-d011-b42d-00c04fc964ff"})
    void actorsThatAreNotAUserIdResolveToNothingAndEraseNothing(String actor) {
        TenantInfo tenant = newTenant();

        assertThat(identities.resolve(tenant.id(), actor)).isEmpty();
        assertThat(identities.erase(tenant.id(), actor)).isFalse();
        assertThat(identities.unlink(tenant.id(), actor)).isFalse();
    }

    @Test
    void aPersonOfAnUnknownTenantIsRefused() {
        assertThatThrownBy(() -> identities.create(UUID.randomUUID(), "Ada Lovelace", "ada@example.com"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("unknown tenant");
    }

    @ParameterizedTest
    @NullAndEmptySource
    @MethodSource("badDisplayNames")
    void badDisplayNamesAreRefusedWithoutQuotingThem(String displayName) {
        TenantInfo tenant = newTenant();

        assertThatThrownBy(() -> identities.create(tenant.id(), displayName, "someone@example.com"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage(BAD_DISPLAY_NAME);
    }

    static Stream<String> badEmails() {
        return Stream.of("a", "@", "a@", "@example.com", "a@b@example.com", "a b@example.com", "a@exa mple.com",
                "a@example.com" + (char) 0x0A, "a" + (char) 0x00 + "@example.com", "a" + (char) 0x202E + "@example.com",
                "a@" + "e".repeat(253));
    }

    @ParameterizedTest
    @NullAndEmptySource
    @MethodSource("badEmails")
    void badEmailsAreRefusedWithoutQuotingThem(String email) {
        TenantInfo tenant = newTenant();

        assertThatThrownBy(() -> identities.create(tenant.id(), "Someone", email))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage(BAD_EMAIL);
    }

    /** Plan C5A, ruling 22: the tenant's people, oldest first, and whether each has signed in; no one else's. */
    @Test
    void listShowsEveryPersonOfTheTenantOldestFirstAndWhetherTheyHaveSignedIn() {
        TenantInfo tenant = newTenant();
        String invited = identities.create(tenant.id(), "Ada Lovelace", "list-" + UUID.randomUUID() + "@example.com");
        clock.set(TEST_START.plusSeconds(1));
        String email = "list-" + UUID.randomUUID() + "@example.com";
        String linked = identities.create(tenant.id(), "Alan Turing", email);
        identities.create(newTenant().id(), "Grace Hopper", "list-" + UUID.randomUUID() + "@example.com");
        links.link("https://idp.example.com", "list-" + UUID.randomUUID(), email, TEST_START);

        assertThat(identities.list(tenant.id())).containsExactly(
                new IdentityStatus(invited, false, TEST_START),
                new IdentityStatus(linked, true, TEST_START.plusSeconds(1)));
    }

    @Test
    void theListOfAnUnknownTenantIsRefused() {
        assertThatThrownBy(() -> identities.list(UUID.randomUUID()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("unknown tenant");
    }

    /** Plan C5A, amendment A23: unlinking deletes the link once and keeps the person, who can link again. */
    @Test
    void unlinkDeletesThePersonsLinkOnceAndTheirNextSignInLinksAgain() {
        TenantInfo tenant = newTenant();
        String email = "unlink-" + UUID.randomUUID() + "@example.com";
        String actor = identities.create(tenant.id(), "Alan Turing", email);
        UUID identity = UUID.fromString(actor.substring("user:".length()));
        String issuer = "https://idp.example.com/" + UUID.randomUUID();
        links.link(issuer, "first-account", email, TEST_START);

        assertThat(identities.unlink(newTenant().id(), actor)).isFalse();
        assertThat(identities.unlink(tenant.id(), actor)).isTrue();
        assertThat(identities.unlink(tenant.id(), actor)).isFalse();
        assertThat(identities.resolve(tenant.id(), actor)).isPresent();
        assertThat(identities.list(tenant.id())).singleElement().extracting(IdentityStatus::linked).isEqualTo(false);
        assertThat(links.link(issuer, "first-account", null, TEST_START)).isEmpty();
        assertThat(links.link(issuer, "second-account", email, TEST_START))
                .contains(new WebUser(identity, tenant.id()));
    }

    @Test
    void anEmailOf254CharactersIsAccepted() {
        TenantInfo tenant = newTenant();
        String email = "a@" + "e".repeat(252);

        String actor = identities.create(tenant.id(), "Someone", email);

        assertThat(identities.resolve(tenant.id(), actor))
                .hasValueSatisfying(identity -> assertThat(identity.email()).isEqualTo(email).hasSize(254));
    }
}
