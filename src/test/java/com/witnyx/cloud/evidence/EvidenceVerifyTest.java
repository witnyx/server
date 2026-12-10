package com.witnyx.cloud.evidence;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.tenant.TenantScope;
import com.witnyx.cloud.testing.MutableClock;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Tamper detection (spec section 7). Each test tampers with its own tenant chain as the owner: it disables the
 * append-only trigger, changes one row and enables the trigger again, all in one transaction. These chains stay
 * broken in the shared database, so no test may expect every chain to verify. Each chain is made, appended to, read
 * and verified in its tenant's scope, as row-level security requires (plan M9b, ruling M9b-1); a verification in a
 * snapshot of that scope, as {@code EvidenceIntegrity} runs it.
 */
class EvidenceVerifyTest extends DatabaseTest {

    private static final String TRIGGER = "evidence_entries_append_only";

    @Autowired
    EvidenceLog log;

    @Autowired
    MutableClock clock;

    @Autowired
    TenantScope scope;

    @BeforeEach
    void resetClock() {
        clock.set(TEST_START);
    }

    /** A new tenant chain with three entries whose subjects are {"n":1}, {"n":2} and {"n":3}. */
    private long chainOfThree() {
        long chain = emptyChain();
        for (int n = 1; n <= 3; n++) {
            int value = n;
            in(chain, () -> log.append(chain, EvidenceType.SOURCE_SNAPSHOT, Map.of("n", value), List.of(), "system"));
        }
        return chain;
    }

    /** A new tenant chain without entries, made in its tenant's scope. */
    private long emptyChain() {
        UUID tenant = UUID.randomUUID();
        return scope.call(tenant, () -> log.createTenantChain(tenant));
    }

    /** {@code work} in the scope of the chain's tenant. */
    private <T> T in(long chain, Supplier<T> work) {
        return scope.call(tenantOf(chain), work);
    }

    /** The chain verified in a snapshot of its tenant's scope. */
    private ChainVerification verify(long chain) {
        return scope.callInSnapshot(tenantOf(chain), () -> log.verify(chain));
    }

    /** The tenant of the chain, as the owner reads it. */
    private static UUID tenantOf(long chain) {
        return ownerJdbc().sql("SELECT tenant_id FROM evidence_chains WHERE id = ?").param(chain)
                .query(UUID.class).single();
    }

    /** As the owner, in one transaction: disable the trigger, run {@code sql} on exactly one row, enable it again. */
    private static void tamper(String sql, Object... params) throws SQLException {
        try (Connection connection = DriverManager.getConnection(
                POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword())) {
            connection.setAutoCommit(false);
            try (Statement statement = connection.createStatement()) {
                statement.execute("ALTER TABLE evidence_entries DISABLE TRIGGER " + TRIGGER);
            }
            try (PreparedStatement statement = connection.prepareStatement(sql)) {
                for (int i = 0; i < params.length; i++) {
                    statement.setObject(i + 1, params[i]);
                }
                assertThat(statement.executeUpdate()).isEqualTo(1);
            }
            try (Statement statement = connection.createStatement()) {
                statement.execute("ALTER TABLE evidence_entries ENABLE TRIGGER " + TRIGGER);
            }
            connection.commit();
        }
        assertThat(ownerJdbc().sql("SELECT tgenabled FROM pg_trigger WHERE tgname = ?").param(TRIGGER)
                .query(String.class).single()).isEqualTo("O");
    }

    @Test
    void anUntouchedChainIsIntact() {
        long chain = chainOfThree();
        assertThat(verify(chain)).isEqualTo(new ChainVerification(chain, true, 3, null, null));
    }

    @Test
    void anEmptyChainIsIntact() {
        long chain = emptyChain();
        assertThat(verify(chain)).isEqualTo(new ChainVerification(chain, true, 0, null, null));
    }

    @Test
    void theOwnerCannotChangeARealRowWhileTheTriggerIsOn() {
        long chain = chainOfThree();
        assertThatThrownBy(() -> ownerJdbc().sql(
                        "UPDATE evidence_entries SET type = 'source_unavailable' WHERE chain_id = ? AND seq = 2")
                .param(chain).update())
                .rootCause().hasMessageContaining("refused: evidence is append-only");
        assertThatThrownBy(() -> ownerJdbc().sql("DELETE FROM evidence_entries WHERE chain_id = ? AND seq = 3")
                .param(chain).update())
                .rootCause().hasMessageContaining("refused: evidence is append-only");
        assertThat(verify(chain).intact()).isTrue();
    }

    @Test
    void changedTextUnderAnUnchangedHashIsAHashMismatch() throws SQLException {
        long chain = chainOfThree();
        tamper("UPDATE evidence_entries SET canonical = replace(canonical, '\"n\":2', '\"n\":20') "
                + "WHERE chain_id = ? AND seq = 2", chain);

        assertThat(verify(chain)).isEqualTo(new ChainVerification(chain, false, 1, 2L, "hash mismatch"));
    }

    @Test
    void reformattedTextWithAMatchingHashIsNotCanonical() throws SQLException {
        long chain = chainOfThree();
        tamper("UPDATE evidence_entries SET canonical = '{ ' || substr(canonical, 2), "
                + "hash = encode(sha256(convert_to('{ ' || substr(canonical, 2), 'UTF8')), 'hex') "
                + "WHERE chain_id = ? AND seq = 2", chain);

        assertThat(verify(chain)).isEqualTo(new ChainVerification(chain, false, 1, 2L, "not canonical"));
    }

    @Test
    void textThatIsNotJsonIsNotCanonicalAndCannotBeRead() throws SQLException {
        long chain = chainOfThree();
        tamper("UPDATE evidence_entries SET canonical = 'not json', "
                + "hash = encode(sha256(convert_to('not json', 'UTF8')), 'hex') WHERE chain_id = ? AND seq = 3", chain);

        assertThat(verify(chain)).isEqualTo(new ChainVerification(chain, false, 2, 3L, "not canonical"));
        assertThatThrownBy(() -> in(chain, () -> log.entries(chain, 1, 10)))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("evidence entry " + chain + "/3 cannot be read; verify the chain");
        assertThatThrownBy(() -> in(chain, () -> log.head(chain)))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("evidence entry " + chain + "/3 cannot be read; verify the chain");
    }

    /** Each case replaces a piece of entry 2's text; the text stays canonical and its hash is recomputed. */
    static Stream<Arguments> textChangesWithARecomputedHash() {
        return Stream.of(
                Arguments.of(",\"v\":1}", "}"),
                Arguments.of(",\"v\":1}", ",\"v\":1,\"x\":1}"),
                Arguments.of("\"v\":1}", "\"v\":2}"),
                Arguments.of("\"chain\":", "\"chain\":9"),
                Arguments.of("\"tenant\":\"", "\"tenant\":\"0"),
                Arguments.of("\"seq\":2,", "\"seq\":7,"),
                Arguments.of("\"actor\":\"system\"", "\"actor\":\"User Name\""),
                Arguments.of("\"artefacts\":[]", "\"artefacts\":[{\"name\":\"Body\",\"sha256\":\"x\"}]"),
                Arguments.of("\"subject\":{\"n\":2}", "\"subject\":[2]"));
    }

    @ParameterizedTest
    @MethodSource("textChangesWithARecomputedHash")
    void hashedTextThatDisagreesWithItsChainOrShapeIsAFieldMismatch(String from, String to) throws SQLException {
        long chain = chainOfThree();
        tamper("UPDATE evidence_entries SET canonical = replace(canonical, ?, ?), "
                + "hash = encode(sha256(convert_to(replace(canonical, ?, ?), 'UTF8')), 'hex') "
                + "WHERE chain_id = ? AND seq = 2", from, to, from, to, chain);

        assertThat(verify(chain)).isEqualTo(new ChainVerification(chain, false, 1, 2L, "field mismatch"));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "recorded_at = recorded_at - interval '1 day'",
            "type = 'source_unavailable'",
            "type = 'deploy'",
            "prev_hash = repeat('1', 64)"})
    void aColumnThatDisagreesWithTheHashedTextIsAFieldMismatch(String change) throws SQLException {
        long chain = chainOfThree();
        tamper("UPDATE evidence_entries SET " + change + " WHERE chain_id = ? AND seq = 2", chain);

        assertThat(verify(chain)).isEqualTo(new ChainVerification(chain, false, 1, 2L, "field mismatch"));
    }

    @Test
    void aRewrittenEntryBreaksTheNextEntrysPrev() throws SQLException {
        long chain = chainOfThree();
        tamper("UPDATE evidence_entries SET canonical = replace(canonical, '\"n\":2', '\"n\":20'), "
                + "hash = encode(sha256(convert_to(replace(canonical, '\"n\":2', '\"n\":20'), 'UTF8')), 'hex') "
                + "WHERE chain_id = ? AND seq = 2", chain);

        assertThat(verify(chain)).isEqualTo(new ChainVerification(chain, false, 2, 3L, "prev mismatch"));
    }

    @Test
    void aMissingEntryIsASeqGap() throws SQLException {
        long chain = chainOfThree();
        tamper("DELETE FROM evidence_entries WHERE chain_id = ? AND seq = 2", chain);

        assertThat(verify(chain)).isEqualTo(new ChainVerification(chain, false, 1, 2L, "seq gap"));
    }

    @Test
    void aMissingLatestEntryIsAHeadMismatch() throws SQLException {
        long chain = chainOfThree();
        tamper("DELETE FROM evidence_entries WHERE chain_id = ? AND seq = 3", chain);

        assertThat(verify(chain)).isEqualTo(new ChainVerification(chain, false, 2, 3L, "head mismatch"));
    }

    @Test
    void verifyReadsOneSnapshotWhileOthersAppend() throws Exception {
        long chain = emptyChain();
        List<ChainVerification> results = new ArrayList<>();

        try (ExecutorService pool = Executors.newVirtualThreadPerTaskExecutor()) {
            List<Future<?>> appenders = new ArrayList<>();
            for (int t = 0; t < 4; t++) {
                appenders.add(pool.submit(() -> {
                    for (int i = 0; i < 25; i++) {
                        int n = i;
                        in(chain, () -> log.append(chain, EvidenceType.SOURCE_SNAPSHOT, Map.of("i", n), List.of(),
                                "system"));
                    }
                    return null;
                }));
            }
            while (appenders.stream().anyMatch(appender -> !appender.isDone())) {
                results.add(verify(chain));
            }
            for (Future<?> appender : appenders) {
                appender.get(60, TimeUnit.SECONDS);
            }
        }
        results.add(verify(chain));

        assertThat(results).allMatch(ChainVerification::intact);
        assertThat(results.getLast().entriesChecked()).isEqualTo(100);
    }

    @Test
    void tamperingWithOneChainLeavesTheOthersIntact() throws SQLException {
        long tampered = chainOfThree();
        long other = chainOfThree();
        tamper("DELETE FROM evidence_entries WHERE chain_id = ? AND seq = 1", tampered);

        assertThat(verify(tampered).intact()).isFalse();
        assertThat(verify(other)).isEqualTo(new ChainVerification(other, true, 3, null, null));
    }
}
