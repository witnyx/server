package com.witnyx.cloud.demo;

import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import org.springframework.boot.sql.init.dependency.DependsOnDatabaseInitialization;
import org.springframework.context.annotation.Lazy;
import org.springframework.context.annotation.Profile;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Set;

/**
 * Keeps the demo off any database but its own throwaway one (plan M9c, ruling M9c-7). It checks when its bean is
 * made, after the migrations and before Tomcat takes a request or any job is scheduled, so a refusal stops the
 * application before the application's own code writes anything. The bean is never lazy, so Spring Boot's lazy
 * initialization cannot put the check off until the application is ready. The database's name must start with
 * {@link #DATABASE_PREFIX}: a real install's is {@code witnyx}, so even a brand-new one, still empty, is refused.
 * Then, as the application role and outside any tenant scope, it reads the tenants' names, the evidence entries it
 * can see (the system chain's) and the anchors' providers: see {@link #decide}.
 */
@Component
@Profile("demo")
@Lazy(false)
@DependsOnDatabaseInitialization
public class DemoGuard {

    /** What the guard found on a database it accepts. */
    public enum State {
        /** Nothing at all: the seeder seeds. */
        FRESH,
        /** Only the demo's own data, from an earlier start on the same database: the seeder keeps it. */
        OWN
    }

    /** How the name of every database the demo runs on starts. */
    public static final String DATABASE_PREFIX = "witnyx_demo";

    /** The refusal. */
    public static final String MESSAGE = "demo: this database holds data that is not the demo's; the demo profile "
            + "runs only on its own throwaway database";

    /**
     * The refusal of the demo's own workspace without an anchor: the seeding anchors in its last step, so the start
     * that made the workspace stopped before it finished (ruling R6).
     */
    public static final String INCOMPLETE = "demo: the previous start did not finish seeding; stop the demo with "
            + "docker compose -f compose.demo.yaml down and start it again";

    private final State state;

    /**
     * Checks the database.
     *
     * @throws IllegalStateException with {@link #MESSAGE} when it is not the demo's own, or {@link #INCOMPLETE} when
     *                               the demo's own seeding did not finish
     */
    public DemoGuard(JdbcClient jdbc, TenantDirectory tenants) {
        String database = jdbc.sql("SELECT current_database()").query(String.class).single();
        if (!database.startsWith(DATABASE_PREFIX)) {
            throw new IllegalStateException(MESSAGE);
        }
        // A tenant listed but not readable counts as another's: no tenant of the demo's has an empty name.
        List<String> tenantNames = tenants.tenantIds().stream()
                .map(id -> tenants.tenant(id).map(TenantInfo::name).orElse(""))
                .toList();
        long visibleEntries = jdbc.sql("SELECT count(*) FROM evidence_entries").query(Long.class).single();
        Set<String> anchorProviders = Set.copyOf(
                jdbc.sql("SELECT DISTINCT provider FROM anchors").query(String.class).list());
        this.state = decide(database, tenantNames, visibleEntries, anchorProviders);
    }

    /** What the guard found when the application started. */
    public State state() {
        return state;
    }

    /**
     * The guard's rule. {@link State#FRESH}: no tenant, no entry, no anchor. {@link State#OWN}: exactly one tenant,
     * named {@link DemoSeeder#WORKSPACE}, at least one anchor, and every anchor's provider is the demo's own,
     * {@link DemoTimestampAuthority#PROVIDER_NAME}. That one tenant with no anchor at all is a seeding that did not
     * finish, since the seeding anchors last.
     *
     * @param database        the database's name
     * @param tenantNames     the name of every tenant
     * @param visibleEntries  the evidence entries the application role sees outside a tenant scope
     * @param anchorProviders the distinct providers of the anchors
     * @throws IllegalStateException with {@link #INCOMPLETE} for the demo's workspace without an anchor, and with
     *                               {@link #MESSAGE} for a database of another name and for anything else
     */
    public static State decide(String database, List<String> tenantNames, long visibleEntries,
                               Set<String> anchorProviders) {
        if (!database.startsWith(DATABASE_PREFIX)) {
            throw new IllegalStateException(MESSAGE);
        }
        if (tenantNames.isEmpty() && visibleEntries == 0 && anchorProviders.isEmpty()) {
            return State.FRESH;
        }
        if (tenantNames.equals(List.of(DemoSeeder.WORKSPACE))) {
            if (anchorProviders.isEmpty()) {
                throw new IllegalStateException(INCOMPLETE);
            }
            if (anchorProviders.equals(Set.of(DemoTimestampAuthority.PROVIDER_NAME))) {
                return State.OWN;
            }
        }
        throw new IllegalStateException(MESSAGE);
    }
}
