package com.witnyx.cloud.ingest;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.apikey.ApiKeyPrincipal;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.apikey.NewApiKey;
import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.ingest.ParsedSbom.ComponentRow;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.testing.MutableClock;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Ruling 19 through the definer function {@code witnyx_production_purls}. The shared database holds other
 * tests' deploys, so each test uses environments and package URLs of its own, made unique by a random token.
 */
class ProductionComponentsTest extends DatabaseTest {

    @Autowired
    ProductionComponents production;

    @Autowired
    DeployRecorder recorder;

    @Autowired
    TenantDirectory directory;

    @Autowired
    ApiKeys keys;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    MutableClock clock;

    private String token;

    @BeforeEach
    void setUp() {
        clock.set(TEST_START);
        token = UUID.randomUUID().toString().substring(0, 8);
    }

    /** An environment name of this test: {@code <label>-<token>}. */
    private String env(String label) {
        return label + "-" + token;
    }

    /** A package URL of this test: {@code pkg:npm/<name>-<token>@<version>}. */
    private String purl(String name, String version) {
        return "pkg:npm/" + name + "-" + token + "@" + version;
    }

    /** A new tenant's service with a key, as the key lookup returns it. */
    private ApiKeyPrincipal service(UUID tenant, String name) {
        UUID service = directory.createService(tenant, name).id();
        NewApiKey key = keys.create(tenant, service);
        return new ApiKeyPrincipal(key.id(), key.prefix(), tenant, service);
    }

    private UUID tenant() {
        TenantInfo tenant = directory.createTenant("Production " + UUID.randomUUID());
        return tenant.id();
    }

    /** Records an upload whose SBOM has these package URLs and one component without one. */
    private DeployReceipt upload(ApiKeyPrincipal key, String environment, String event, String... purls) {
        byte[] sbomBytes = ("sbom " + UUID.randomUUID()).getBytes(StandardCharsets.UTF_8);
        List<ComponentRow> rows = new ArrayList<>();
        for (String purl : purls) {
            rows.add(new ComponentRow(rows.size(), purl, "name", "1"));
        }
        rows.add(new ComponentRow(rows.size(), null, "no-purl", "1"));
        ParsedSbom sbom = new ParsedSbom(Sha256.hex(sbomBytes), "cyclonedx", "1.6", rows.size(), purls.length, rows);
        byte[] metadata = ("{\"uploadVersion\": 1, \"environment\": \"" + environment + "\", \"event\": \"" + event
                + "\"}").getBytes(StandardCharsets.UTF_8);
        return recorder.record(key, UploadMetadata.parse(metadata), metadata, sbom, sbomBytes, null);
    }

    @Test
    void theLatestDeployOfEachServiceAndEnvironmentCounts() {
        UUID tenant = tenant();
        ApiKeyPrincipal api = service(tenant, "api");
        ApiKeyPrincipal web = service(tenant, "web");

        upload(api, env("prod"), "deploy", purl("a", "1.0.0"), purl("old", "1.0.0"));
        clock.advance(Duration.ofMinutes(5));
        upload(api, env("prod"), "deploy", purl("a", "2.0.0"));
        upload(web, env("prod"), "deploy", purl("b", "1.0.0"));

        assertThat(production.purls(List.of(env("prod"))))
                .containsExactly(purl("a", "2.0.0"), purl("b", "1.0.0"));
    }

    /**
     * "Latest" goes by the chain alone: the later upload wins even when the clock was set back between the two, so
     * its receive time is earlier.
     */
    @Test
    void theLaterUploadWinsEvenWithAnEarlierReceiveTime() {
        ApiKeyPrincipal api = service(tenant(), "api");

        clock.set(TEST_START.plus(Duration.ofHours(1)));
        DeployReceipt first = upload(api, env("prod"), "deploy", purl("a", "1.0.0"));
        clock.set(TEST_START);
        DeployReceipt second = upload(api, env("prod"), "deploy", purl("a", "2.0.0"));

        assertThat(second.receivedAt()).isBefore(first.receivedAt());
        assertThat(second.evidenceSeq()).isGreaterThan(first.evidenceSeq());
        assertThat(production.purls(List.of(env("prod")))).containsExactly(purl("a", "2.0.0"));
    }

    /** Two uploads received in the same millisecond: the one later in the chain is the latest. */
    @Test
    void inTheSameMillisecondTheLaterUploadWins() {
        ApiKeyPrincipal api = service(tenant(), "api");

        upload(api, env("prod"), "deploy", purl("a", "1.0.0"));
        upload(api, env("prod"), "deploy", purl("a", "2.0.0"));

        assertThat(production.purls(List.of(env("prod")))).containsExactly(purl("a", "2.0.0"));
    }

    @Test
    void releaseEventsNeverCount() {
        UUID tenant = tenant();
        ApiKeyPrincipal api = service(tenant, "api");
        ApiKeyPrincipal web = service(tenant, "web");

        upload(api, env("prod"), "deploy", purl("a", "1.0.0"));
        clock.advance(Duration.ofMinutes(5));
        upload(api, env("prod"), "release", purl("a", "2.0.0"));
        upload(web, env("prod"), "release", purl("b", "1.0.0"));

        assertThat(production.purls(List.of(env("prod")))).containsExactly(purl("a", "1.0.0"));
    }

    @Test
    void onlyTheNamedEnvironmentsCount() {
        ApiKeyPrincipal api = service(tenant(), "api");

        upload(api, env("prod"), "deploy", purl("a", "1.0.0"));
        upload(api, env("eu"), "deploy", purl("a", "2.0.0"));
        upload(api, env("staging"), "deploy", purl("a", "3.0.0"));

        assertThat(production.purls(List.of(env("prod")))).containsExactly(purl("a", "1.0.0"));
        assertThat(production.purls(List.of(env("prod"), env("eu"))))
                .containsExactly(purl("a", "1.0.0"), purl("a", "2.0.0"));
        assertThat(production.purls(List.of(env("none")))).isEmpty();
        assertThat(production.purls(List.of())).isEmpty();
    }

    /** Ruling 6: the function reads across tenants, and returns each package URL once, in byte order. */
    @Test
    void twoTenantsPackageUrlsAreMergedDeduplicatedAndInByteOrder() {
        ApiKeyPrincipal first = service(tenant(), "api");
        ApiKeyPrincipal second = service(tenant(), "api");

        upload(first, env("prod"), "deploy", purl("shared", "1.0.0"), purl("b", "1.0.0"));
        upload(second, env("prod"), "deploy", purl("shared", "1.0.0"), purl("B", "1.0.0"), purl("b-x", "1.0.0"));

        assertThat(production.purls(List.of(env("prod")))).containsExactly(
                purl("B", "1.0.0"), purl("b", "1.0.0"), purl("b-x", "1.0.0"), purl("shared", "1.0.0"));
    }

    /** With no scope the application sees no deploy, yet the function answers. */
    @Test
    void noTenantScopeIsNeeded() {
        ApiKeyPrincipal api = service(tenant(), "api");

        upload(api, env("prod"), "deploy", purl("a", "1.0.0"));

        assertThat(jdbc.sql("SELECT count(*) FROM deploy_components").query(Long.class).single()).isZero();
        assertThat(production.purls(List.of(env("prod")))).containsExactly(purl("a", "1.0.0"));
    }

    @Test
    void theFunctionIsAStableDefinerFunctionWithAFixedSearchPath() {
        Map<String, Object> function = ownerJdbc().sql("""
                        SELECT prosecdef, provolatile, array_to_string(proconfig, ';') AS config,
                               pg_get_userbyid(proowner) AS owner
                        FROM pg_proc WHERE proname = 'witnyx_production_purls'""")
                .query().singleRow();

        assertThat(function)
                .containsEntry("prosecdef", true)
                .containsEntry("provolatile", "s")
                .containsEntry("config", "search_path=pg_catalog, public, pg_temp")
                .containsEntry("owner", "witnyx_definer");
    }

    /** No EXECUTE for PUBLIC: only the owner and the application role may call the function. */
    @Test
    void onlyTheOwnerAndTheApplicationRoleMayExecuteTheFunction() {
        List<String> grantees = ownerJdbc().sql("""
                        SELECT coalesce(r.rolname, 'PUBLIC') FROM pg_proc p
                        CROSS JOIN LATERAL aclexplode(p.proacl) a
                        LEFT JOIN pg_roles r ON r.oid = a.grantee
                        WHERE p.proname = 'witnyx_production_purls' AND a.privilege_type = 'EXECUTE'""")
                .query(String.class).list();

        assertThat(grantees).containsExactlyInAnyOrder("witnyx_definer", APP_ROLE);
    }
}
