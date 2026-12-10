package com.witnyx.cloud.radar;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Which findings of a stored report v1 are approved "not affected" decisions (plan C3, ruling 7). The fixture
 * {@code mixed.json} has seven findings: an active exploited one (0), an approved vulnerability with aliases (1), a
 * pending-review one (2), an {@code eol} one that claims {@code not_affected} (3), an approved exploited one (4),
 * an approved one without a package URL (5) and an expired one, which the CLI reports as {@code active} (6).
 */
class ReportNotAffectedTest {

    private static byte[] fixture(String name) {
        try (InputStream in = ReportNotAffectedTest.class.getResourceAsStream("/report/" + name)) {
            if (in == null) {
                throw new IllegalStateException("no fixture " + name);
            }
            return in.readAllBytes();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static byte[] bytes(String json) {
        return json.getBytes(StandardCharsets.UTF_8);
    }

    @Test
    void onlyApprovedNotAffectedExploitedAndVulnerabilityFindingsWithAPackageUrlCount() {
        List<NotAffected> decisions = ReportNotAffected.read(fixture("mixed.json"));

        assertThat(decisions).extracting(NotAffected::index).containsExactly(1, 4);
    }

    @Test
    void theIdsAreTheFindingIdAndItsAliasesWithoutRepeatsInSortedOrder() {
        List<NotAffected> decisions = ReportNotAffected.read(fixture("mixed.json"));

        assertThat(decisions).containsExactly(
                new NotAffected(1, List.of("CVE-2021-23337", "GHSA-35jh-r3h4-6jhm"), "pkg:npm/lodash@4.17.20"),
                new NotAffected(4, List.of("CVE-2024-3094", "DEBIAN-CVE-2024-3094"),
                        "pkg:deb/debian/xz-utils@5.6.0"));
    }

    @Test
    void aFindingWithoutAliasesHasItsIdOnly() {
        byte[] report = bytes("""
                {"findings": [{"id": "CVE-2026-1", "kind": "vulnerability", "status": "not_affected",
                  "component": {"purl": "pkg:npm/a@1"},
                  "details": {"assessment": {"approvedBy": "Dana"}}}]}""");

        assertThat(ReportNotAffected.read(report))
                .containsExactly(new NotAffected(0, List.of("CVE-2026-1"), "pkg:npm/a@1"));
    }

    @Test
    void aFindingThatCannotBeUsedIsSkippedWhateverElseSitsAroundIt() {
        byte[] report = bytes("""
                {"findings": [
                  "text",
                  {"kind": "vulnerability", "status": "not_affected", "component": {"purl": "pkg:npm/a@1"},
                   "details": {"assessment": {"approvedBy": "Dana"}}},
                  {"id": " ", "kind": "vulnerability", "status": "not_affected", "component": {"purl": "pkg:npm/a@1"},
                   "details": {"assessment": {"approvedBy": "Dana"}}},
                  {"id": 7, "kind": "vulnerability", "status": "not_affected", "component": {"purl": "pkg:npm/a@1"},
                   "details": {"assessment": {"approvedBy": "Dana"}}},
                  {"id": "A-1", "kind": "vulnerability", "status": "not_affected", "component": {"purl": 5},
                   "details": {"assessment": {"approvedBy": "Dana"}}},
                  {"id": "A-2", "kind": "vulnerability", "status": "not_affected", "component": "pkg:npm/a@1",
                   "details": {"assessment": {"approvedBy": "Dana"}}},
                  {"id": "A-3", "kind": "quality", "status": "not_affected", "component": {"purl": "pkg:npm/a@1"},
                   "details": {"assessment": {"approvedBy": "Dana"}}},
                  {"id": "A-4", "kind": "vulnerability", "status": "pending_review", "component": {"purl": "pkg:npm/a@1"},
                   "details": {"assessment": {"approvedBy": "Dana"}}},
                  {"id": "A-5", "kind": "vulnerability", "status": "not_affected", "component": {"purl": "pkg:npm/a@1"},
                   "details": {"aliases": ["B-5", 3, null, "", {"x": 1}, "A-0"],
                              "assessment": {"approvedBy": "Dana"}}}]}""");

        assertThat(ReportNotAffected.read(report))
                .containsExactly(new NotAffected(8, List.of("A-0", "A-5", "B-5"), "pkg:npm/a@1"));
    }

    @Test
    void aDecisionWithoutAPersonsApprovalIsNoDecision() {
        byte[] report = bytes("""
                {"findings": [
                  {"id": "N-0", "kind": "vulnerability", "status": "not_affected", "component": {"purl": "pkg:npm/a@1"}},
                  {"id": "N-1", "kind": "vulnerability", "status": "not_affected", "component": {"purl": "pkg:npm/a@1"},
                   "details": {"aliases": ["N-1x"]}},
                  {"id": "N-2", "kind": "vulnerability", "status": "not_affected", "component": {"purl": "pkg:npm/a@1"},
                   "details": {"assessment": {"assessedBy": "claude-code"}}},
                  {"id": "N-3", "kind": "vulnerability", "status": "not_affected", "component": {"purl": "pkg:npm/a@1"},
                   "details": {"assessment": {"approvedBy": ""}}},
                  {"id": "N-4", "kind": "vulnerability", "status": "not_affected", "component": {"purl": "pkg:npm/a@1"},
                   "details": {"assessment": {"approvedBy": "  "}}},
                  {"id": "N-5", "kind": "vulnerability", "status": "not_affected", "component": {"purl": "pkg:npm/a@1"},
                   "details": {"assessment": {"approvedBy": 7}}},
                  {"id": "N-6", "kind": "exploited", "status": "not_affected", "component": {"purl": "pkg:npm/a@1"},
                   "details": {"assessment": {"approvedBy": {"name": "Dana"}}}},
                  {"id": "N-7", "kind": "vulnerability", "status": "not_affected", "component": {"purl": "pkg:npm/a@1"},
                   "details": {"assessment": "Dana"}},
                  {"id": "N-8", "kind": "vulnerability", "status": "not_affected", "component": {"purl": "pkg:npm/a@1"},
                   "details": {"assessment": {"approvedBy": "Dana"}}}]}""");

        assertThat(ReportNotAffected.read(report)).containsExactly(new NotAffected(8, List.of("N-8"), "pkg:npm/a@1"));
    }

    @Test
    void theApproversNameIsNeverPartOfADecision() {
        byte[] report = bytes("""
                {"findings": [{"id": "N-9", "kind": "vulnerability", "status": "not_affected",
                  "component": {"purl": "pkg:npm/a@1"},
                  "details": {"assessment": {"approvedBy": "Dana Example <dana@example.com>"}}}]}""");

        assertThat(ReportNotAffected.read(report)).singleElement()
                .satisfies(decision -> assertThat(decision.toString()).doesNotContain("Dana", "example.com"));
    }

    @Test
    void aReportWithoutAFindingsArrayHasNoDecisions() {
        assertThat(ReportNotAffected.read(bytes("{}"))).isEmpty();
        assertThat(ReportNotAffected.read(bytes("{\"findings\": {}}"))).isEmpty();
        assertThat(ReportNotAffected.read(bytes("{\"findings\": []}"))).isEmpty();
        assertThat(ReportNotAffected.read(bytes("[]"))).isEmpty();
    }

    @Test
    void aReportThatDoesNotParseHasNoDecisions() {
        assertThat(ReportNotAffected.read(bytes("this is not json"))).isEmpty();
        assertThat(ReportNotAffected.read(bytes(""))).isEmpty();
        assertThat(ReportNotAffected.read(bytes("{\"findings\": []} trailing"))).isEmpty();
        assertThat(ReportNotAffected.read(new byte[] {(byte) 0xFF, (byte) 0xFE, '{', 0, '}', 0})).isEmpty();
    }

    @Test
    void aDuplicateMemberAnywhereInTheReportMakesItUnusable() {
        assertThat(ReportNotAffected.read(fixture("duplicate-member.json"))).isEmpty();
    }

    @Test
    void aPurlOverTheBoundsIsSkippedLikeAnyOtherUnusableFinding() {
        String slashes = "pkg:" + "/".repeat(17) + "npm/a@1";
        String longPurl = "pkg:npm/" + "a".repeat(2048);
        byte[] report = bytes("""
                {"findings": [
                  {"id": "S-0", "kind": "vulnerability", "status": "not_affected", "component": {"purl": "%s"},
                   "details": {"assessment": {"approvedBy": "Dana"}}},
                  {"id": "S-1", "kind": "vulnerability", "status": "not_affected", "component": {"purl": "%s"},
                   "details": {"assessment": {"approvedBy": "Dana"}}},
                  {"id": "S-2", "kind": "vulnerability", "status": "not_affected", "component": {"purl": "pkg:npm/a@1"},
                   "details": {"assessment": {"approvedBy": "Dana"}}}]}""".formatted(slashes, longPurl));

        assertThat(ReportNotAffected.read(report)).containsExactly(new NotAffected(2, List.of("S-2"), "pkg:npm/a@1"));
    }
}
