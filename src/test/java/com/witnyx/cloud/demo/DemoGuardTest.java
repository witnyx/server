package com.witnyx.cloud.demo;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.tenant.TenantDirectory;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;

import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The demo runs only on its own throwaway database (plan M9c, ruling M9c-7): one whose name starts with
 * {@code witnyx_demo} and that is empty or holds only the demo's data, its seeding finished. Anything else, a
 * brand-new real install included, stops the application.
 */
class DemoGuardTest extends DatabaseTest {

    private static final String MESSAGE = "demo: this database holds data that is not the demo's; the demo profile "
            + "runs only on its own throwaway database";

    private static final String INCOMPLETE = "demo: the previous start did not finish seeding; stop the demo with "
            + "docker compose -f compose.demo.yaml down and start it again";

    @Autowired
    private JdbcClient jdbc;

    @Autowired
    private TenantDirectory directory;

    @Test
    void anEmptyDatabaseIsFresh() {
        assertThat(DemoGuard.decide("witnyx_demo", List.of(), 0, Set.of())).isEqualTo(DemoGuard.State.FRESH);
        assertThat(DemoGuard.decide("witnyx_demo_0123abcd", List.of(), 0, Set.of())).isEqualTo(DemoGuard.State.FRESH);
    }

    /** A real install before its first job has written anything: empty, but not the demo's. */
    @Test
    void anEmptyDatabaseOfAnotherNameIsRefused() {
        assertRefused("witnyx", List.of(), 0, Set.of());
        assertRefused("postgres", List.of(), 0, Set.of());
    }

    @Test
    void theDemosOwnDataIsOwn() {
        assertThat(DemoGuard.decide("witnyx_demo", List.of("Demo workspace"), 120, Set.of("demo-tsa")))
                .isEqualTo(DemoGuard.State.OWN);
        assertThat(DemoGuard.decide("witnyx_demo_0123abcd", List.of("Demo workspace"), 7, Set.of("demo-tsa")))
                .isEqualTo(DemoGuard.State.OWN);
    }

    /**
     * The demo's workspace without an anchor: the seeding anchors last, so the start that made the workspace did not
     * finish (ruling R6). The data is the demo's, but not a usable sample, so the demo says to start again.
     */
    @Test
    void theDemosWorkspaceWithoutAnAnchorIsAnUnfinishedSeeding() {
        assertIncomplete(0);
        assertIncomplete(120);
    }

    /** The name decides first: another database is refused as not the demo's, whatever it holds. */
    @Test
    void theDemosWorkspaceInAnotherDatabaseIsRefused() {
        assertRefused("witnyx", List.of("Demo workspace"), 0, Set.of());
        assertRefused("witnyx", List.of("Demo workspace"), 120, Set.of("demo-tsa"));
    }

    @Test
    void aDatabaseWithOtherTenantsIsRefused() {
        assertRefused("witnyx_demo", List.of("Demo workspace", "Acme"), 120, Set.of("demo-tsa"));
        assertRefused("witnyx_demo", List.of("Acme"), 0, Set.of());
    }

    @Test
    void aDatabaseWithForeignAnchorsIsRefused() {
        assertRefused("witnyx_demo", List.of("Demo workspace"), 120, Set.of("demo-tsa", "example-tsa"));
        assertRefused("witnyx_demo", List.of("Demo workspace"), 120, Set.of("example-tsa"));
    }

    /** A real install's first hours: the archiver has recorded the feeds, and no one has a workspace yet. */
    @Test
    void aDatabaseWithFeedRecordsButNoTenantIsRefused() {
        assertRefused("witnyx_demo", List.of(), 2, Set.of());
        assertRefused("witnyx_demo", List.of(), 2, Set.of("example-tsa"));
        assertRefused("witnyx_demo", List.of(), 0, Set.of("demo-tsa"));
    }

    @Test
    void theSharedTestDatabaseIsRefused() {
        assertThatThrownBy(() -> new DemoGuard(jdbc, directory))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage(MESSAGE);
    }

    private static void assertIncomplete(long visibleEntries) {
        assertThatThrownBy(() -> DemoGuard.decide("witnyx_demo", List.of("Demo workspace"), visibleEntries, Set.of()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage(INCOMPLETE);
    }

    private static void assertRefused(String database, List<String> tenantNames, long visibleEntries,
                                      Set<String> anchorProviders) {
        assertThatThrownBy(() -> DemoGuard.decide(database, tenantNames, visibleEntries, anchorProviders))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage(MESSAGE);
    }
}
