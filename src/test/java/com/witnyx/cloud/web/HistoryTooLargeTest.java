package com.witnyx.cloud.web;

import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.TestPropertySource;

import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Plan M9d, scan F1: a tenant whose chain is longer than {@code witnyx.limits.max-history-entries} (5 here) gets
 * {@code 503 history_too_large} from every route that reads its history, and a dossier export is refused before it
 * appends anything; another tenant is not touched.
 */
@ExtendWith(OutputCaptureExtension.class)
@TestPropertySource(properties = {
        "witnyx.limits.max-history-entries=5",
        "witnyx.web.exports-enabled=true"})
class HistoryTooLargeTest extends WebTest {

    private static final String TOO_LARGE = "{\"error\":{\"code\":\"history_too_large\",\"message\":\"this "
            + "workspace's history is larger than this server reads at once; the operator can raise "
            + "witnyx.limits.max-history-entries\"}}";

    @Autowired
    EvidenceLog evidence;

    /** A signed-in person of a new tenant whose chain holds {@code deploys} entries, one service. */
    private record Workspace(SignedIn person, UUID service) {
    }

    private Workspace workspace(int deploys) {
        SignedIn person = signedIn();
        UUID service = directory.createService(person.tenant(), "shop-api").id();
        clock.set(Instant.parse("2026-11-14T10:00:00Z"));
        for (int i = 0; i < deploys; i++) {
            fixtures.deploy(person.tenant(), service, "production", "pkg:npm/left-pad@1.3." + i);
        }
        clock.set(TEST_START);
        return new Workspace(person, service);
    }

    @Test
    void theServicesPageOfATenantOverTheLimitIs503HistoryTooLargeAndAnotherTenantIs200() {
        Workspace big = workspace(6);
        Workspace small = workspace(5);

        HttpResponse<String> refused = big.person().session().send("GET", "/api/v1/services", null);
        HttpResponse<String> served = small.person().session().send("GET", "/api/v1/services", null);

        assertThat(refused.statusCode()).isEqualTo(503);
        assertThat(refused.body()).isEqualTo(TOO_LARGE);
        assertThat(served.statusCode()).as("exactly the limit is read").isEqualTo(200);
        assertThat(big.person().session().send("GET", "/api/v1/services/" + big.service() + "/timeline", null)
                .statusCode()).isEqualTo(503);
    }

    /** The refusal writes its own paced line, with the tenant's id and numbers (review of the scan). */
    @Test
    void theRefusalWritesOnePacedLineWithTheTenantsIdAndNumbers(CapturedOutput output) {
        Workspace big = workspace(6);
        // the pacer belongs to the shared application, which earlier tests refused through
        clock.advance(Duration.ofMinutes(2));
        int before = output.getAll().length();

        big.person().session().send("GET", "/api/v1/services", null);
        big.person().session().send("GET", "/api/v1/findings", null);

        assertThat(output.getAll().substring(before).lines()
                .filter(line -> line.contains("requests answered 503 history_too_large")).toList())
                .singleElement().asString().contains(" WARN ").containsPattern("web: the history of tenant "
                        + big.person().tenant() + " has 6 entries, more than witnyx.limits.max-history-entries "
                        + "\\(5\\); requests answered 503 history_too_large since the last such line: [1-9][0-9]*$");
    }

    @Test
    void theFindingsPageOfATenantOverTheLimitIs503HistoryTooLarge() {
        Workspace big = workspace(6);
        Workspace small = workspace(1);

        HttpResponse<String> refused = big.person().session().send("GET", "/api/v1/findings", null);

        assertThat(refused.statusCode()).isEqualTo(503);
        assertThat(refused.body()).isEqualTo(TOO_LARGE);
        assertThat(small.person().session().send("GET", "/api/v1/findings", null).statusCode()).isEqualTo(200);
    }

    @Test
    void anExportOfATenantOverTheLimitIs503HistoryTooLargeAndAppendsNothing() {
        Workspace big = workspace(6);
        UUID tenant = big.person().tenant();
        long chain = directory.tenant(tenant).orElseThrow().evidenceChainId();
        EvidenceEntry before = scope.call(tenant, () -> evidence.head(chain)).orElseThrow();
        Map<String, String> form = new LinkedHashMap<>();
        form.put("scope", "service");
        form.put("service", big.service().toString());
        form.put("from", "2026-11-14");
        form.put("to", "2026-11-15");

        HttpResponse<byte[]> answer = big.person().session().postForm("/api/v1/exports", form);

        assertThat(answer.statusCode()).isEqualTo(503);
        assertThat(new String(answer.body(), StandardCharsets.UTF_8)).isEqualTo(TOO_LARGE);
        assertThat(scope.call(tenant, () -> evidence.head(chain)).orElseThrow().seq()).isEqualTo(before.seq());
    }
}
