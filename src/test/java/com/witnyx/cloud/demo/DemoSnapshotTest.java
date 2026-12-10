package com.witnyx.cloud.demo;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

/**
 * The committed recording against the code that replays it (plan M9c, ruling M9c-6; review focus 5): the demo's start
 * asks exactly what was recorded, so a change to a request shows here, offline, and not as a demo with fewer
 * findings. And what the sample shows on the demo's first screen (decision 6): an exploited finding that deploy B
 * fixed, and one that is still open.
 */
class DemoSnapshotTest extends DemoTest {

    @Autowired
    private ReplayHttpClient replay;

    @Autowired
    private FeedSnapshot snapshot;

    @Test
    void theRecordingAnswersEveryRequestAndEveryAnswerIsUsed() {
        assertThat(replay.misses()).isZero();
        assertThat(replay.answered()).containsExactlyInAnyOrderElementsOf(snapshot.exchanges());
    }

    /** Spring4Shell, on Spring Framework 5.3.15 in deploy A; deploy B's 5.3.20 is not affected. */
    @Test
    void cve202222965WasFixedByDeployB() {
        JdbcClient owner = ownerJdbc();

        assertThat(owner.sql("""
                        SELECT f.environment, f.exploited_source, f.closed_as, d.environment, d.commit_sha
                        FROM findings f LEFT JOIN deploys d ON d.id = f.closed_deploy
                        WHERE 'CVE-2022-22965' = ANY (f.ids)""")
                .query((rs, n) -> tuple(rs.getString(1), rs.getString(2), rs.getString(3), rs.getString(4),
                        rs.getString(5)))
                .list())
                .isNotEmpty()
                .containsOnly(tuple("production", "cisa-kev", "fixed", "production", DemoSeeder.DEPLOY_B));
    }

    /** Apache Tomcat's CVE-2025-24813, on tomcat-embed-core 9.0.63 in deploy B, listed by CISA as exploited. */
    @Test
    void anExploitedFindingStaysOpen() {
        JdbcClient owner = ownerJdbc();

        assertThat(owner.sql("""
                        SELECT f.exploited_source, d.commit_sha
                        FROM findings f JOIN deploys d ON d.id = f.opened_deploy
                        WHERE 'CVE-2025-24813' = ANY (f.ids) AND f.closed_as IS NULL""")
                .query((rs, n) -> tuple(rs.getString(1), rs.getString(2)))
                .list())
                .isNotEmpty()
                .containsOnly(tuple("cisa-kev", DemoSeeder.DEPLOY_A));
    }
}
