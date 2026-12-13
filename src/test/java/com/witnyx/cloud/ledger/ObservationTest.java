package com.witnyx.cloud.ledger;

import com.witnyx.cloud.crypto.Sha256;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** One row of the ledger: what it accepts, how it normalises, and the content hash that deduplicates it. */
class ObservationTest {

    private static final String SHA = "a".repeat(64);
    private static final Instant AS_OF = Instant.parse("2026-11-16T07:15:02.345Z");
    private static final String NUL = String.valueOf((char) 0);
    private static final String LONE_SURROGATE = String.valueOf((char) 0xD800);

    @Test
    void anExploitedListingKeepsItsValues() {
        Observation observation = new Observation("cisa-kev", Observation.OBSERVED, "CVE-2021-44228",
                List.of("CVE-2021-44228"), null, null, true, AS_OF, SHA, null);

        assertThat(observation.source()).isEqualTo("cisa-kev");
        assertThat(observation.grade()).isEqualTo("observed");
        assertThat(observation.recordId()).isEqualTo("CVE-2021-44228");
        assertThat(observation.aliases()).containsExactly("CVE-2021-44228");
        assertThat(observation.packageKey()).isNull();
        assertThat(observation.affected()).isNull();
        assertThat(observation.exploited()).isTrue();
        assertThat(observation.asOf()).isEqualTo(AS_OF);
        assertThat(observation.artefactSha256()).isEqualTo(SHA);
        assertThat(observation.historyRef()).isNull();
    }

    @Test
    void theGradesAreObservedAndReconstructed() {
        assertThat(Observation.OBSERVED).isEqualTo("observed");
        assertThat(Observation.RECONSTRUCTED).isEqualTo("reconstructed");
        assertThat(Observation.SOURCES)
                .containsExactlyInAnyOrder("cisa-kev", "enisa-kev", "osv", "ghsa", "euvd", "nvd");
    }

    @ParameterizedTest
    @ValueSource(strings = {"cisa-kev", "enisa-kev", "osv", "ghsa", "euvd", "nvd"})
    void eachLedgerSourceIsAccepted(String source) {
        assertThat(observation(source, "observed", "CVE-2021-44228", List.of()).source()).isEqualTo(source);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"kev-history", "ghsa-history", "CISA-KEV", "github", "osv "})
    void anyOtherSourceIsRefused(String source) {
        assertThatThrownBy(() -> observation(source, "observed", "CVE-2021-44228", List.of()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("source must be one of cisa-kev, enisa-kev, osv, ghsa, euvd, nvd");
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"Observed", "guessed", "reconstructed "})
    void anyOtherGradeIsRefused(String grade) {
        assertThatThrownBy(() -> observation("nvd", grade, "CVE-2021-44228", List.of()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("grade must be observed or reconstructed");
    }

    @ParameterizedTest
    @ValueSource(strings = {"CVE-2021-44228", "GHSA-jfh8-c2jp-5v3q", "EUVD-2021-34768", "PYSEC-2021-19",
            "GO-2022-0001", "RUSTSEC-2021-0001:x.y", "ab"})
    void recordIdsInTheTablesPatternAreAccepted(String recordId) {
        assertThat(observation("osv", "observed", recordId, List.of()).recordId()).isEqualTo(recordId);
    }

    @Test
    void aRecordIdOf128CharactersIsAccepted() {
        String recordId = "A" + "1".repeat(127);

        assertThat(observation("osv", "observed", recordId, List.of()).recordId()).isEqualTo(recordId);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"A", "1CVE-2021-44228", "-CVE", "CVE 2021", "CVE-2021-44228\n", "CVE/2021", "CVE-2021-44228?"})
    void otherRecordIdsAreRefused(String recordId) {
        assertThatThrownBy(() -> observation("osv", "observed", recordId, List.of()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("record ID must match [A-Za-z][A-Za-z0-9._:-]{1,127}");
    }

    @Test
    void aRecordIdOf129CharactersIsRefused() {
        assertThatThrownBy(() -> observation("osv", "observed", "A" + "1".repeat(128), List.of()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("record ID must match [A-Za-z][A-Za-z0-9._:-]{1,127}");
    }

    @Test
    void aliasesAreSortedWithoutDuplicatesAndAlwaysHoldTheRecordId() {
        Observation observation = observation("enisa-kev", "observed", "CVE-2021-44228",
                List.of("EUVD-2021-34768", "GHSA-jfh8-c2jp-5v3q", "EUVD-2021-34768"));

        assertThat(observation.aliases())
                .containsExactly("CVE-2021-44228", "EUVD-2021-34768", "GHSA-jfh8-c2jp-5v3q");
        assertThatThrownBy(() -> observation.aliases().add("CVE-1999-0001"))
                .isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void aliasesSortByCharacterSoUppercaseComesFirst() {
        Observation observation = observation("osv", "observed", "abc", List.of("Abc", "ABC"));

        assertThat(observation.aliases()).containsExactly("ABC", "Abc", "abc");
    }

    @Test
    void theAliasesAreCopied() {
        List<String> aliases = new ArrayList<>(List.of("EUVD-2021-34768"));
        Observation observation = observation("enisa-kev", "observed", "CVE-2021-44228", aliases);

        aliases.add("EUVD-2099-1");

        assertThat(observation.aliases()).containsExactly("CVE-2021-44228", "EUVD-2021-34768");
    }

    @Test
    void anAliasOutsideTheRecordIdPatternIsRefused() {
        for (String alias : new String[] {"", "x", "CVE 2021", "see https://example.test", "A" + "1".repeat(128)}) {
            assertThatThrownBy(() -> observation("osv", "observed", "CVE-2021-44228", List.of(alias)))
                    .as(alias)
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("aliases must match [A-Za-z][A-Za-z0-9._:-]{1,127}");
        }
        assertThatThrownBy(() -> observation("osv", "observed", "CVE-2021-44228", Arrays.asList("CVE-1999-0001", null)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("aliases must match [A-Za-z][A-Za-z0-9._:-]{1,127}");
    }

    @Test
    void missingAliasesAsOfOrArtefactAreRefused() {
        assertThatThrownBy(() -> new Observation("osv", "observed", "CVE-2021-44228", null, null, null, false,
                AS_OF, SHA, null)).isInstanceOf(NullPointerException.class).hasMessage("aliases");
        assertThatThrownBy(() -> new Observation("osv", "observed", "CVE-2021-44228", List.of(), null, null, false,
                null, SHA, null)).isInstanceOf(NullPointerException.class).hasMessage("asOf");
    }

    @Test
    void aPackageKeyIsKept() {
        Observation observation = withPackage("maven:org.apache.logging.log4j:log4j-core");

        assertThat(observation.packageKey()).isEqualTo("maven:org.apache.logging.log4j:log4j-core");
    }

    @Test
    void anEmptyPackageKeyOrOneThePostgresTextCannotHoldIsRefused() {
        for (String packageKey : new String[] {"", "npm:a" + NUL, "npm:" + LONE_SURROGATE}) {
            assertThatThrownBy(() -> withPackage(packageKey))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("package key must be null or text without NUL or lone surrogates, not empty");
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void affectedIsKeptAsAnUnmodifiableCopyWithLongIntegers() {
        List<String> versions = new ArrayList<>(List.of("2.14.1", "2.14.0"));
        Map<String, Object> events = new LinkedHashMap<>();
        events.put("introduced", "2.0.0");
        events.put("fixed", "2.15.0");
        Map<String, Object> affected = new LinkedHashMap<>();
        affected.put("versions", versions);
        affected.put("ranges", List.of(Map.of("type", "ECOSYSTEM", "events", List.of(events))));
        affected.put("count", 2);
        affected.put("note", null);

        Observation observation = withAffected(affected);
        versions.add("2.13.0");
        events.put("fixed", "9.9.9");

        Map<String, Object> expected = new LinkedHashMap<>();
        expected.put("versions", List.of("2.14.1", "2.14.0"));
        expected.put("ranges", List.of(Map.of("type", "ECOSYSTEM",
                "events", List.of(Map.of("introduced", "2.0.0", "fixed", "2.15.0")))));
        expected.put("count", 2L);
        expected.put("note", null);
        assertThat(observation.affected()).isEqualTo(expected);
        assertThat(observation.affected().get("count")).isInstanceOf(Long.class);
        assertThatThrownBy(() -> observation.affected().put("x", 1)).isInstanceOf(UnsupportedOperationException.class);
        assertThatThrownBy(() -> ((List<Object>) observation.affected().get("versions")).add("x"))
                .isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void anIntegerAndALongOfTheSameValueGiveEqualObservations() {
        assertThat(withAffected(Map.of("n", 1))).isEqualTo(withAffected(Map.of("n", 1L)));
    }

    @Test
    void affectedOutsideTheCanonicalModelIsRefused() {
        List<Map<String, Object>> refused = List.of(
                Map.of("score", 9.8),
                Map.of("when", Instant.EPOCH),
                Map.of("big", 9_007_199_254_740_992L),
                Map.of("text", "a" + NUL),
                Map.of("a" + NUL, "key"),
                Map.of("list", List.of("ok", "b" + NUL)),
                Map.of("text", LONE_SURROGATE));

        for (Map<String, Object> affected : refused) {
            assertThatThrownBy(() -> withAffected(affected))
                    .as(affected.keySet().toString())
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("affected must be canonical JSON without NUL characters");
        }
    }

    @ParameterizedTest
    @NullSource
    @MethodSource("notSha256")
    void anArtefactThatIsNotASha256IsRefused(String sha256) {
        assertThatThrownBy(() -> new Observation("osv", "observed", "CVE-2021-44228", List.of(), null, null, false,
                AS_OF, sha256, null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("artefact SHA-256 must be 64 lowercase hex characters");
    }

    static Stream<String> notSha256() {
        return Stream.of("", "A".repeat(64), "a".repeat(63), "a".repeat(65), "sha256:" + "a".repeat(57));
    }

    @Test
    void aHistoryRefOfOneTo300CharactersIsKept() {
        assertThat(withHistory("cisagov/kev-data@2dd57cfafb7bfc237b22d9cb0749fe44923d8c3f").historyRef())
                .isEqualTo("cisagov/kev-data@2dd57cfafb7bfc237b22d9cb0749fe44923d8c3f");
        assertThat(withHistory("x").historyRef()).isEqualTo("x");
        assertThat(withHistory("h".repeat(300)).historyRef()).hasSize(300);
    }

    @Test
    void anEmptyOrLongerHistoryRefOrOnePostgresCannotHoldIsRefused() {
        for (String historyRef : new String[] {"", "h".repeat(301), "ref" + NUL, "ref" + LONE_SURROGATE}) {
            assertThatThrownBy(() -> withHistory(historyRef))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("history ref must be null or 1 to 300 characters without NUL or lone surrogates");
        }
    }

    @Test
    void asOfIsCutToMilliseconds() {
        Observation observation = new Observation("nvd", "reconstructed", "CVE-2021-44228", List.of(), null, null,
                false, Instant.parse("2021-12-10T10:15:09.143999999Z"), SHA, null);

        assertThat(observation.asOf()).isEqualTo(Instant.parse("2021-12-10T10:15:09.143Z"));
    }

    /** The content hash is pinned to the canonical text of the four members it covers. */
    @Test
    void theContentHashIsTheSha256OfTheCanonicalAliasesPackageAffectedAndExploited() {
        Observation listing = new Observation("enisa-kev", "observed", "CVE-2021-44228",
                List.of("EUVD-2021-34768"), null, null, true, AS_OF, SHA, null);
        Observation ranged = new Observation("osv", "observed", "GHSA-jfh8-c2jp-5v3q",
                List.of("CVE-2021-44228"), "maven:org.apache.logging.log4j:log4j-core",
                Map.of("versions", List.of("2.14.1"),
                        "ranges", List.of(Map.of("type", "ECOSYSTEM",
                                "events", List.of(Map.of("introduced", "2.0"), Map.of("fixed", "2.15.0"))))),
                false, AS_OF, SHA, null);

        assertThat(listing.contentSha256()).isEqualTo(sha256(
                "{\"affected\":null,\"aliases\":[\"CVE-2021-44228\",\"EUVD-2021-34768\"],"
                        + "\"exploited\":true,\"packageKey\":null}"));
        assertThat(ranged.contentSha256()).isEqualTo(sha256(
                "{\"affected\":{\"ranges\":[{\"events\":[{\"introduced\":\"2.0\"},{\"fixed\":\"2.15.0\"}],"
                        + "\"type\":\"ECOSYSTEM\"}],\"versions\":[\"2.14.1\"]},"
                        + "\"aliases\":[\"CVE-2021-44228\",\"GHSA-jfh8-c2jp-5v3q\"],"
                        + "\"exploited\":false,\"packageKey\":\"maven:org.apache.logging.log4j:log4j-core\"}"));
    }

    /** The dedupe index holds source, grade and record ID beside the hash; when and where it was seen are not content. */
    @Test
    void theContentHashIgnoresWhoSaidItWhenAndWhere() {
        Observation first = new Observation("cisa-kev", "observed", "CVE-2021-44228", List.of(), null, null, true,
                AS_OF, SHA, null);
        Observation later = new Observation("enisa-kev", "reconstructed", "CVE-2021-44228", List.of(), null, null,
                true, AS_OF.plusSeconds(86_400), "b".repeat(64), "cisagov/kev-data@" + "c".repeat(40));

        assertThat(later.contentSha256()).isEqualTo(first.contentSha256());
    }

    @Test
    void theContentHashChangesWithEachMemberItCovers() {
        Observation base = new Observation("osv", "observed", "CVE-2021-44228", List.of(), "npm:lodash",
                Map.of("versions", List.of("1.0.0")), false, AS_OF, SHA, null);
        List<Observation> changed = List.of(
                new Observation("osv", "observed", "CVE-2021-44228", List.of("GHSA-jfh8-c2jp-5v3q"), "npm:lodash",
                        Map.of("versions", List.of("1.0.0")), false, AS_OF, SHA, null),
                new Observation("osv", "observed", "CVE-2021-44228", List.of(), "npm:lodash-es",
                        Map.of("versions", List.of("1.0.0")), false, AS_OF, SHA, null),
                new Observation("osv", "observed", "CVE-2021-44228", List.of(), null,
                        Map.of("versions", List.of("1.0.0")), false, AS_OF, SHA, null),
                new Observation("osv", "observed", "CVE-2021-44228", List.of(), "npm:lodash",
                        Map.of("versions", List.of("1.0.1")), false, AS_OF, SHA, null),
                new Observation("osv", "observed", "CVE-2021-44228", List.of(), "npm:lodash",
                        null, false, AS_OF, SHA, null),
                new Observation("osv", "observed", "CVE-2021-44228", List.of(), "npm:lodash",
                        Map.of("versions", List.of("1.0.0")), true, AS_OF, SHA, null));

        assertThat(changed).extracting(Observation::contentSha256)
                .doesNotHaveDuplicates()
                .doesNotContain(base.contentSha256());
    }

    // --- upstream (issue #17) ---

    /** A row without upstream IDs keeps the hash it had before the column existed, so it is not stored again. */
    @Test
    void theContentHashCoversUpstreamOnlyWhenItIsNotEmpty() {
        Observation without = distribution(List.of());
        Observation with = distribution(List.of("CVE-2023-4911"));

        assertThat(without).isEqualTo(new Observation("osv", "observed", "DEBIAN-CVE-2023-4911", List.of(),
                "deb:glibc", null, false, AS_OF, SHA, null));
        assertThat(without.contentSha256()).isEqualTo(sha256(
                "{\"affected\":null,\"aliases\":[\"DEBIAN-CVE-2023-4911\"],\"exploited\":false,"
                        + "\"packageKey\":\"deb:glibc\"}"));
        assertThat(with.contentSha256()).isEqualTo(sha256(
                "{\"affected\":null,\"aliases\":[\"DEBIAN-CVE-2023-4911\"],\"exploited\":false,"
                        + "\"packageKey\":\"deb:glibc\",\"upstream\":[\"CVE-2023-4911\"]}"));
        assertThat(distribution(List.of("CVE-2023-4911", "CVE-2023-4806")).contentSha256())
                .as("the order is OSV's, and it is content")
                .isNotEqualTo(distribution(List.of("CVE-2023-4806", "CVE-2023-4911")).contentSha256());
    }

    @Test
    void upstreamKeepsItsOrderAndIsACopy() {
        List<String> upstream = new ArrayList<>(List.of("GHSA-2222-3333-4444", "CVE-2023-4911"));

        Observation observation = distribution(upstream);
        upstream.clear();

        assertThat(observation.upstream()).containsExactly("GHSA-2222-3333-4444", "CVE-2023-4911");
        assertThatThrownBy(() -> observation.upstream().add("CVE-2023-4806"))
                .isInstanceOf(UnsupportedOperationException.class);
    }

    /** Only what the core keeps (CVE and GHSA IDs, each once) that are also identifiers, as the parser leaves them. */
    @Test
    void upstreamRefusesWhatTheCoreDropsATwiceAndANonIdentifier() {
        List<List<String>> refused = List.of(
                List.of("DEBIAN-CVE-2023-4911"),
                List.of("CVE-2023-4911", "CVE-2023-4911"),
                List.of("cve-2023-4911"),
                List.of("CVE-2023-" + "4".repeat(130)),
                Arrays.asList("CVE-2023-4911", null));

        for (List<String> upstream : refused) {
            assertThatThrownBy(() -> distribution(upstream)).as(String.valueOf(upstream))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("upstream must hold CVE and GHSA IDs that match [A-Za-z][A-Za-z0-9._:-]{1,127}, "
                            + "each once");
        }
        assertThatThrownBy(() -> new Observation("osv", "observed", "DEBIAN-CVE-2023-4911", List.of(), null, null,
                false, AS_OF, SHA, null, null)).isInstanceOf(NullPointerException.class);
    }

    /** Only OSV records have an upstream; the other sources' rows never do. */
    @ParameterizedTest
    @ValueSource(strings = {"cisa-kev", "enisa-kev", "euvd", "nvd"})
    void upstreamIsKeptForOsvAndGitHubRowsOnly(String source) {
        assertThatThrownBy(() -> new Observation(source, "observed", "CVE-2023-4911", List.of(), null, null, true,
                AS_OF, SHA, null, List.of("CVE-2023-4911")))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("upstream must be empty for a source other than osv and ghsa");
        assertThat(new Observation("ghsa", "observed", "GHSA-2222-3333-4444", List.of(), null, null, false, AS_OF,
                SHA, null, List.of("CVE-2023-4911")).upstream()).containsExactly("CVE-2023-4911");
    }

    /** {@code upstreamOf} is what the parser keeps of an OSV record's {@code upstream}. */
    @Test
    void upstreamOfKeepsTheCveAndGhsaIdentifiersInOrderOnceEach() {
        assertThat(Observation.upstreamOf(Arrays.asList("GHSA-2222-3333-4444", "CVE-2023-4911",
                "DEBIAN-CVE-2023-4911", "CVE-2023-4911", null, "cve-2023-4806", "CVE-2023-" + "4".repeat(130),
                "CVE-2023-4806"))).containsExactly("GHSA-2222-3333-4444", "CVE-2023-4911", "CVE-2023-4806");
        assertThat(Observation.upstreamOf(List.of())).isEmpty();
    }

    /** One flaw: one CVE at most and one GHSA at most. Its IDs are the record's identifiers. */
    @Test
    void theUpstreamIdsOfOneFlawAreIdentifiers() {
        Observation debian = distribution(List.of("CVE-2023-4911"));
        Observation chainguard = new Observation("osv", "observed", "CGA-2222-3333-4444", List.of(), null, null,
                false, AS_OF, SHA, null, List.of("CVE-2023-4911", "GHSA-2222-3333-4444"));

        assertThat(debian.identifiers()).containsExactly("CVE-2023-4911", "DEBIAN-CVE-2023-4911");
        assertThat(debian.exploitedLookups()).isEmpty();
        assertThat(chainguard.identifiers())
                .containsExactly("CGA-2222-3333-4444", "CVE-2023-4911", "GHSA-2222-3333-4444");
        assertThat(chainguard.exploitedLookups()).isEmpty();
        assertThat(debian.aliases()).as("the aliases stay what the record said")
                .containsExactly("DEBIAN-CVE-2023-4911");
    }

    /** Several flaws: the advisory's CVEs are only looked up on the exploited lists. */
    @Test
    void theCvesOfAnAdvisoryForSeveralFlawsAreExploitedLookupsOnly() {
        Observation rhsa = new Observation("osv", "observed", "RHSA-2023:5453", List.of(), null, null, false, AS_OF,
                SHA, null, List.of("CVE-2023-4911", "CVE-2023-4527", "CVE-2023-4806", "CVE-2023-4813"));
        Observation twoAdvisories = new Observation("osv", "observed", "OSV-2099-1", List.of("CVE-2099-0001"), null,
                null, false, AS_OF, SHA, null, List.of("CVE-2099-0001", "GHSA-2222-3333-4444", "GHSA-5555-6666-7777"));

        assertThat(rhsa.identifiers()).containsExactly("RHSA-2023:5453");
        assertThat(rhsa.exploitedLookups())
                .containsExactly("CVE-2023-4527", "CVE-2023-4806", "CVE-2023-4813", "CVE-2023-4911");
        // two GitHub advisories are two flaws; a CVE already among the aliases is an identifier, not a lookup
        assertThat(twoAdvisories.identifiers()).containsExactly("CVE-2099-0001", "OSV-2099-1");
        assertThat(twoAdvisories.exploitedLookups()).isEmpty();
        assertThat(observation("cisa-kev", "observed", "CVE-2023-4911", List.of()).identifiers())
                .containsExactly("CVE-2023-4911");
    }

    @Test
    void identifiersCanBeWorkedOutFromAStoredRowsColumns() {
        assertThat(Observation.identifiers("DSA-5514-1", List.of("DSA-5514-1"), List.of("CVE-2023-4911")))
                .containsExactly("CVE-2023-4911", "DSA-5514-1");
        assertThat(Observation.identifiers("RHSA-2023:5453", List.of("RHSA-2023:5453"),
                List.of("CVE-2023-4911", "CVE-2023-4806"))).containsExactly("RHSA-2023:5453");
    }

    // --- ecosystem (issue #16) ---

    /**
     * A row without an ecosystem keeps the hash it had before the column existed, so it is not stored again. Two
     * entries of one record can differ only in their ecosystem (Red Hat's {@code rhel_e4s} and {@code rhel_tus}
     * streams fix in the same version), so the hash covers it: each is its own row.
     */
    @Test
    void theContentHashCoversTheEcosystemOnlyWhenThereIsOne() {
        Observation without = inEcosystem(null);
        Observation with = inEcosystem("Debian:12");

        assertThat(distribution(List.of()).ecosystem()).isNull();
        assertThat(without).isEqualTo(distribution(List.of()));
        assertThat(without.contentSha256()).isEqualTo(sha256(
                "{\"affected\":null,\"aliases\":[\"DEBIAN-CVE-2023-4911\"],\"exploited\":false,"
                        + "\"packageKey\":\"deb:glibc\"}"));
        assertThat(with.contentSha256()).isEqualTo(sha256(
                "{\"affected\":null,\"aliases\":[\"DEBIAN-CVE-2023-4911\"],\"ecosystem\":\"Debian:12\","
                        + "\"exploited\":false,\"packageKey\":\"deb:glibc\"}"));
        assertThat(inEcosystem("Debian:13").contentSha256()).isNotEqualTo(with.contentSha256());
    }

    /** As OSV wrote it, 1 to 200 characters of text PostgreSQL can store; the parser leaves out anything else. */
    @Test
    void theEcosystemIsStorableTextOfAtMost200Characters() {
        assertThat(inEcosystem("Red Hat:enterprise_linux:8::baseos").ecosystem())
                .isEqualTo("Red Hat:enterprise_linux:8::baseos");
        assertThat(inEcosystem("e".repeat(200)).ecosystem()).hasSize(200);
        for (String refused : List.of("", "e".repeat(201), "Debian:" + NUL, "Debian:" + LONE_SURROGATE)) {
            assertThatThrownBy(() -> inEcosystem(refused)).as(refused.length() + " characters")
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("ecosystem must be null or 1 to 200 characters without NUL or lone surrogates");
        }
    }

    /** Only OSV records have an ecosystem; the other sources' rows never do. */
    @ParameterizedTest
    @ValueSource(strings = {"cisa-kev", "enisa-kev", "euvd", "nvd"})
    void theEcosystemIsKeptForOsvAndGitHubRowsOnly(String source) {
        assertThatThrownBy(() -> new Observation(source, "observed", "CVE-2023-4911", List.of(), null, null, true,
                AS_OF, SHA, null, List.of(), "Debian:12"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("ecosystem must be null for a source other than osv and ghsa");
        assertThat(new Observation("ghsa", "observed", "GHSA-2222-3333-4444", List.of(), "npm:lodash", null, false,
                AS_OF, SHA, null, List.of(), "npm").ecosystem()).isEqualTo("npm");
    }

    /** {@code ecosystemOf} is what the parser keeps of an entry's {@code package.ecosystem}. */
    @Test
    void ecosystemOfKeepsStorableTextOfAtMost200Characters() {
        assertThat(Observation.ecosystemOf("Ubuntu:Pro:FIPS-updates:22.04:LTS"))
                .isEqualTo("Ubuntu:Pro:FIPS-updates:22.04:LTS");
        assertThat(Observation.ecosystemOf("e".repeat(200))).hasSize(200);
        for (String dropped : Arrays.asList(null, "", "e".repeat(201), "Debian:" + NUL, "Debian:" + LONE_SURROGATE)) {
            assertThat(Observation.ecosystemOf(dropped)).as(String.valueOf(dropped)).isNull();
        }
    }

    private static Observation inEcosystem(String ecosystem) {
        return new Observation("osv", "observed", "DEBIAN-CVE-2023-4911", List.of(), "deb:glibc", null, false, AS_OF,
                SHA, null, List.of(), ecosystem);
    }

    private static Observation distribution(List<String> upstream) {
        return new Observation("osv", "observed", "DEBIAN-CVE-2023-4911", List.of(), "deb:glibc", null, false, AS_OF,
                SHA, null, upstream);
    }

    private static Observation observation(String source, String grade, String recordId, List<String> aliases) {
        return new Observation(source, grade, recordId, aliases, null, null, false, AS_OF, SHA, null);
    }

    private static Observation withPackage(String packageKey) {
        return new Observation("osv", "observed", "CVE-2021-44228", List.of(), packageKey, null, false, AS_OF, SHA,
                null);
    }

    private static Observation withAffected(Map<String, Object> affected) {
        return new Observation("osv", "observed", "CVE-2021-44228", List.of(), "npm:lodash", affected, false, AS_OF,
                SHA, null);
    }

    private static Observation withHistory(String historyRef) {
        return new Observation("cisa-kev", "reconstructed", "CVE-2021-44228", List.of(), null, null, true, AS_OF,
                SHA, historyRef);
    }

    private static String sha256(String text) {
        return Sha256.hex(text.getBytes(StandardCharsets.UTF_8));
    }
}
