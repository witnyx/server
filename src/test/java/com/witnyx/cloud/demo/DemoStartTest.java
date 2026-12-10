package com.witnyx.cloud.demo;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.witnyx.cloud.anchor.AnchorJob;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.archiver.Archiver;
import com.witnyx.cloud.ledger.LedgerJobs;
import com.witnyx.cloud.radar.FindingStore;
import com.witnyx.cloud.radar.RadarJob;
import com.witnyx.cloud.tenant.IdentityDirectory;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.web.WebProperties;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.TestPropertySource;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

/**
 * The demo's start on a new database (plan M9c, ruling M9c-7): it seeds the workspace, its service and the person
 * who signs in, then ends with the ready line and the code line (ruling M9c-3). This class's context is the start's
 * own, shared only with {@link DemoSeedTest}: the seeder's log is captured from before it starts ({@link SeederLog}).
 */
@TestPropertySource(properties = "witnyx.test.demo-context=start")
@ContextConfiguration(initializers = SeederLog.Attach.class)
class DemoStartTest extends DemoTest {

    @Autowired
    private JdbcClient jdbc;

    @Autowired
    private TenantDirectory directory;

    @Autowired
    private IdentityDirectory identities;

    @Autowired
    private ApiKeys keys;

    @Autowired
    private Archiver archiver;

    @Autowired
    private LedgerJobs ledger;

    @Autowired
    private RadarJob radar;

    @Autowired
    private AnchorJob anchor;

    @Autowired
    private FindingStore findings;

    @Autowired
    private DemoSignInCode startCode;

    @Autowired
    private WebProperties web;

    @Test
    void theWorkspaceTheServiceAndThePersonExist() {
        JdbcClient owner = ownerJdbc();

        assertThat(owner.sql("SELECT name FROM tenants").query(String.class).list())
                .containsExactly("Demo workspace");
        assertThat(owner.sql("SELECT t.name, s.name FROM services s JOIN tenants t ON t.id = s.tenant_id")
                .query((rs, n) -> tuple(rs.getString(1), rs.getString(2))).list())
                .containsExactly(tuple("Demo workspace", "petclinic"));
        assertThat(owner.sql("""
                        SELECT t.name, i.display_name, i.email
                        FROM identities i JOIN tenants t ON t.id = i.tenant_id""")
                .query((rs, n) -> tuple(rs.getString(1), rs.getString(2), rs.getString(3))).list())
                .containsExactly(tuple("Demo workspace", "Demo person", "demo@example.com"));
    }

    @Test
    void theStartEndsWithTheReadyLineThenTheCodeLine() {
        List<ILoggingEvent> events = SeederLog.startOf(code());

        assertThat(events).hasSizeGreaterThanOrEqualTo(2);
        assertThat(events.subList(events.size() - 2, events.size()))
                .extracting(ILoggingEvent::getLevel, ILoggingEvent::getFormattedMessage)
                .containsExactly(
                        tuple(Level.INFO, "demo: ready at " + baseUrl()),
                        tuple(Level.INFO, "demo: sign in with code " + code()));
        assertThat(events).extracting(ILoggingEvent::getFormattedMessage)
                .filteredOn(message -> message.contains(code())).hasSize(1);
        assertThat(events).extracting(ILoggingEvent::getFormattedMessage)
                .noneMatch(message -> message.contains("demo@example.com") || message.contains("Demo person")
                        || message.contains("wxk_"));
    }

    @Test
    void afterTheStartTheGuardFindsTheDemosOwnData() {
        assertThat(new DemoGuard(jdbc, directory).state()).isEqualTo(DemoGuard.State.OWN);
    }

    /**
     * The application started again on the database the first start seeded (the database kept running): the guard
     * finds the demo's own data, and the seeder keeps it, seeds nothing and ends the start as the first one did.
     */
    @Test
    void aSecondStartOnTheSeededDatabaseKeepsItsData() {
        DemoSeeder again = new DemoSeeder(new DemoGuard(jdbc, directory), directory, identities, keys, archiver,
                ledger, radar, anchor, findings, startCode, web, port());
        ListAppender<ILoggingEvent> secondStart = new ListAppender<>();

        SeederLog.divert(secondStart, again::onReady);

        assertThat(secondStart.list)
                .extracting(ILoggingEvent::getLevel, ILoggingEvent::getFormattedMessage)
                .containsExactly(
                        tuple(Level.INFO, "demo: kept the data of the previous start"),
                        tuple(Level.INFO, "demo: ready at " + baseUrl()),
                        tuple(Level.INFO, "demo: sign in with code " + code()));
        JdbcClient owner = ownerJdbc();
        assertThat(owner.sql("""
                        SELECT (SELECT count(*) FROM tenants), (SELECT count(*) FROM services),
                               (SELECT count(*) FROM identities), (SELECT count(*) FROM api_keys),
                               (SELECT count(*) FROM deploys)""")
                .query((rs, n) -> List.of(rs.getLong(1), rs.getLong(2), rs.getLong(3), rs.getLong(4), rs.getLong(5)))
                .single())
                .containsExactly(1L, 1L, 1L, 1L, 3L);
    }
}
