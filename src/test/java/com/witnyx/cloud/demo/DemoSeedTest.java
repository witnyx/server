package com.witnyx.cloud.demo;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.spi.ILoggingEvent;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.TestPropertySource;

import java.io.IOException;
import java.io.InputStream;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

/**
 * The demo's sample as its start leaves it (plan M9c, ruling M9c-7): one workspace with one service, three deploys of
 * spring-petclinic uploaded over the app's own upload address with a key that is then revoked, every chain anchored
 * by the demo's own authority, and one summary line that counts what the radar found. It shares the start's context
 * with {@link DemoStartTest}, whose seeder log it reads.
 */
@TestPropertySource(properties = "witnyx.test.demo-context=start")
@ContextConfiguration(initializers = SeederLog.Attach.class)
class DemoSeedTest extends DemoTest {

    private static final Pattern SUMMARY = Pattern.compile(
            "demo: seeded 3 deploys of petclinic: ([0-9]+) open findings, ([0-9]+) of them known exploited");

    @Test
    void theWorkspaceHasOneServiceThreeDeploysAndOnePerson() throws IOException {
        JdbcClient owner = ownerJdbc();

        assertThat(owner.sql("SELECT name FROM tenants").query(String.class).list()).containsExactly("Demo workspace");
        assertThat(owner.sql("SELECT name FROM services").query(String.class).list()).containsExactly("petclinic");
        assertThat(owner.sql("SELECT display_name, email FROM identities")
                .query((rs, n) -> tuple(rs.getString(1), rs.getString(2))).list())
                .containsExactly(tuple("Demo person", "demo@example.com"));
        String sbomA = sha256(DemoSeeder.SBOM_A);
        String sbomB = sha256(DemoSeeder.SBOM_B);
        assertThat(owner.sql("""
                        SELECT environment, event, commit_sha, reported_at IS NULL, sbom_sha256, report_sha256 IS NULL
                        FROM deploys ORDER BY evidence_seq""")
                .query((rs, n) -> tuple(rs.getString(1), rs.getString(2), rs.getString(3), rs.getBoolean(4),
                        rs.getString(5), rs.getBoolean(6)))
                .list())
                .containsExactly(
                        tuple("production", "deploy", DemoSeeder.DEPLOY_A, true, sbomA, true),
                        tuple("staging", "deploy", DemoSeeder.DEPLOY_B, true, sbomB, true),
                        tuple("production", "deploy", DemoSeeder.DEPLOY_B, true, sbomB, true));
    }

    @Test
    void theSeedKeyIsRevoked() {
        JdbcClient owner = ownerJdbc();

        assertThat(owner.sql("SELECT count(*), count(revoked_at) FROM api_keys")
                .query((rs, n) -> List.of(rs.getLong(1), rs.getLong(2))).single())
                .containsExactly(1L, 1L);
        assertThat(owner.sql("SELECT count(*) FROM deploys d JOIN api_keys k ON k.id = d.api_key_id")
                .query(Long.class).single()).isEqualTo(3);
    }

    @Test
    void everyChainIsAnchoredByTheDemoAuthority() {
        JdbcClient owner = ownerJdbc();
        long workspaceChain = owner.sql("SELECT evidence_chain_id FROM tenants").query(Long.class).single();
        long systemChain = owner.sql("SELECT id FROM evidence_chains WHERE kind = 'system'").query(Long.class).single();

        assertThat(owner.sql("SELECT provider FROM anchors").query(String.class).list())
                .isNotEmpty()
                .containsOnly(DemoTimestampAuthority.PROVIDER_NAME);
        assertThat(owner.sql("SELECT DISTINCT chain_id FROM anchor_leaves").query(Long.class).list())
                .contains(workspaceChain, systemChain);
    }

    @Test
    void theSummaryLineCountsTheFindings() {
        List<ILoggingEvent> events = SeederLog.startOf(code());
        List<ILoggingEvent> summaries = events.stream()
                .filter(event -> SUMMARY.matcher(event.getFormattedMessage()).matches())
                .toList();
        JdbcClient owner = ownerJdbc();
        long open = owner.sql("SELECT count(*) FROM findings WHERE closed_as IS NULL").query(Long.class).single();
        long exploited = owner.sql("""
                        SELECT count(*) FROM findings WHERE closed_as IS NULL AND exploited_source IS NOT NULL""")
                .query(Long.class).single();

        assertThat(summaries).hasSize(1);
        ILoggingEvent summary = summaries.getFirst();
        assertThat(summary.getLevel()).isEqualTo(Level.INFO);
        assertThat(events.indexOf(summary)).as("the line before the ready line").isEqualTo(events.size() - 3);
        Matcher counts = SUMMARY.matcher(summary.getFormattedMessage());
        assertThat(counts.matches()).isTrue();
        assertThat(Long.parseLong(counts.group(1))).isEqualTo(open);
        assertThat(Long.parseLong(counts.group(2))).isEqualTo(exploited);
    }

    private static String sha256(String resource) throws IOException {
        try (InputStream in = DemoSeedTest.class.getClassLoader().getResourceAsStream(resource)) {
            assertThat(in).as(resource).isNotNull();
            return HttpExchanges.sha256(in.readAllBytes());
        }
    }
}
