package com.witnyx.cloud.web;

import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * {@code POST /api/v1/exports} while {@code witnyx.web.exports-enabled} is off, its default (plan C5A, amendment
 * A17): the address takes no form body, so the body gate refuses every form with {@code 415}, before the CSRF check
 * reads it (plan C5B1, review ruling R22), and nothing is appended; the availability says so. The admin command still
 * exports.
 */
class ExportsOffTest extends WebTest {

    @Autowired
    EvidenceLog evidenceLog;

    @Test
    void everyExportFormIs415AndAppendsNothing() {
        SignedIn person = signedIn();
        UUID service = directory.createService(person.tenant(), "shop-api").id();
        fixtures.deploy(person.tenant(), service, "production", "pkg:npm/left-pad@1.3.0");
        long chain = directory.tenant(person.tenant()).orElseThrow().evidenceChainId();
        EvidenceEntry before = scope.call(person.tenant(), () -> evidenceLog.head(chain)).orElseThrow();

        for (Map<String, String> form : List.of(
                Map.of("scope", "service", "service", service.toString(), "from", "2026-11-14", "to", "2026-11-15"),
                Map.of("scope", "vulnerability", "vulnerability", "CVE-2026-12345"),
                Map.of("scope", "service", "service", "not-an-id", "from", "2026-13-01"),
                Map.<String, String>of())) {
            HttpResponse<byte[]> answer = person.session().postForm("/api/v1/exports", form);

            assertThat(answer.statusCode()).as(form.toString()).isEqualTo(415);
            assertThat(new String(answer.body(), StandardCharsets.UTF_8)).isEqualTo("{\"error\":{\"code\":"
                    + "\"bad_request\",\"message\":\"this address does not take a body of this content type\"}}");
        }
        assertThat(scope.call(person.tenant(), () -> evidenceLog.head(chain))).contains(before);
    }

    /** The page asks first, and says exports are not available yet (the controller's ruling on question 1). */
    @Test
    void availabilityIsFalseWhileExportsAreOff() {
        SignedIn person = signedIn();

        HttpResponse<String> answer = person.session().get("/api/v1/exports/availability");

        assertThat(answer.statusCode()).isEqualTo(200);
        assertThat(answer.headers().firstValue("Content-Type")).hasValue("application/json");
        assertThat(answer.body()).isEqualTo("{\"enabled\":false}");
    }

    @Test
    void signedOutTheAvailabilityIs401() {
        HttpResponse<String> answer = WebSession.signedOut(port).get("/api/v1/exports/availability");

        assertThat(answer.statusCode()).isEqualTo(401);
        assertThat(answer.body()).isEqualTo(WebSecurityTest.SIGNED_OUT);
    }
}
