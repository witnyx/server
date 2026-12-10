package com.witnyx.cloud;

import com.witnyx.cloud.archiver.ArchiverJob;
import com.witnyx.cloud.testing.MutableClock;
import com.witnyx.cloud.testing.RecordingSleeper;
import com.witnyx.cloud.time.Sleeper;
import com.zaxxer.hikari.HikariDataSource;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.ApplicationContext;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.TaskScheduler;
import org.springframework.scheduling.concurrent.SimpleAsyncTaskScheduler;
import org.springframework.test.util.ReflectionTestUtils;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Clock;
import javax.sql.DataSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CloudApplicationTest extends DatabaseTest {

    @LocalServerPort
    int port;

    @Autowired
    JdbcClient jdbc;

    @Test
    void healthEndpointReportsUp() throws Exception {
        try (HttpClient client = HttpClient.newHttpClient()) {
            HttpResponse<String> response = client.send(
                    HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/actuator/health")).build(),
                    HttpResponse.BodyHandlers.ofString());
            assertThat(response.statusCode()).isEqualTo(200);
            assertThat(response.body()).contains("\"status\":\"UP\"");
        }
    }

    @Test
    void applicationConnectsAsTheAppRoleNotTheOwner() {
        String user = jdbc.sql("SELECT current_user").query(String.class).single();
        assertThat(user).isEqualTo(APP_ROLE);
    }

    @Test
    void flywayAppliedTheBaselineAsTheOwner() {
        Integer applied = ownerJdbc().sql("SELECT count(*) FROM flyway_schema_history WHERE success")
                .query(Integer.class).single();
        assertThat(applied).isGreaterThanOrEqualTo(1);
    }

    @Autowired
    Clock injectedClock;

    @Autowired
    Sleeper injectedSleeper;

    @Test
    void testsGetTheReplaceableClockAndSleeper() {
        assertThat(injectedClock).isInstanceOf(MutableClock.class);
        assertThat(injectedSleeper).isInstanceOf(RecordingSleeper.class);
    }

    @Autowired
    DataSource dataSource;

    @Autowired
    Flyway flyway;

    /**
     * Spec section 7, "nothing stops silently": a statement may run for 2 minutes and a socket may stay silent for 5,
     * so a hung database call ends with an error instead of holding a job forever. Migrations run on Flyway's own
     * owner connection, which has neither limit.
     */
    @Test
    void applicationConnectionsTimeOutButMigrationConnectionsDoNot() throws Exception {
        assertThat(jdbc.sql("SHOW statement_timeout").query(String.class).single()).isEqualTo("2min");
        assertThat(dataSource.unwrap(HikariDataSource.class).getConnectionInitSql())
                .isEqualTo("SET statement_timeout = '120s'");
        try (Connection connection = dataSource.getConnection()) {
            assertThat(connection.getNetworkTimeout()).isEqualTo(300_000);
        }

        DataSource migrations = flyway.getConfiguration().getDataSource();
        assertThat(migrations).isNotInstanceOf(HikariDataSource.class);
        try (Connection connection = migrations.getConnection();
             Statement statement = connection.createStatement();
             ResultSet result = statement.executeQuery("SHOW statement_timeout")) {
            assertThat(result.next()).isTrue();
            assertThat(result.getString(1)).isEqualTo("0");
            assertThat(connection.getNetworkTimeout()).isZero();
        }
    }

    @Autowired
    TaskScheduler taskScheduler;

    /** At shutdown the scheduler waits up to 90 s for a running job (compose allows the app 120 s to stop). */
    @Test
    void theSchedulerWaitsForRunningJobsAtShutdown() {
        assertThat(taskScheduler).isInstanceOf(SimpleAsyncTaskScheduler.class);
        assertThat(ReflectionTestUtils.getField(taskScheduler, "taskTerminationTimeout")).isEqualTo(90_000L);
    }

    @Autowired
    ArchiverJob archiverJob;

    /** The archiver's startup run goes to that same scheduler, so the wait covers it too (plan C5B1, ruling 14). */
    @Test
    void theArchiversStartupRunGoesToTheManagedScheduler() {
        assertThat(ReflectionTestUtils.getField(archiverJob, "scheduler")).isSameAs(taskScheduler);
    }

    @Autowired
    ApplicationContext context;

    /** The test profile turns both jobs off, so the start-up of this context logged both warnings. */
    @Test
    void theDisabledJobWarningsListenForApplicationReady() {
        assertThat(context.getBeansOfType(DisabledJobWarnings.class)).hasSize(1);
    }

    @Test
    void appRoleCannotReadFlywayHistory() {
        assertThatThrownBy(() -> jdbc.sql("SELECT count(*) FROM flyway_schema_history").query(Integer.class).single())
                .rootCause().hasMessageContaining("permission denied");
    }
}
