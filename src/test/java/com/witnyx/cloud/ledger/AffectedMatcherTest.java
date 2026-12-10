package com.witnyx.cloud.ledger;

import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.json.CanonicalJson;
import com.witnyx.cloud.ledger.osv.OsvRecordParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Ruling 26: the OSV schema's evaluation with the core's version ordering. The first two tests use the real record
 * GHSA-jfh8-c2jp-5v3q (Log4Shell) as OSV served it on 16 Nov 2026, and its oldest version in
 * {@code github/advisory-database} (commit a251e548 of 15 Feb 2022), both read through {@link OsvRecordParser}.
 */
class AffectedMatcherTest {

    static final String LOG4J_CORE = "maven:org.apache.logging.log4j:log4j-core";

    /** The package key of the tests that are not about one ecosystem: any key but a Go one. */
    private static final String OTHER_KEY = "npm:example";

    /** Today's record: three ranges (2.0-beta9 to 2.3.1, 2.4 to 2.12.2, 2.13.0 to 2.15.0) and their versions. */
    @ParameterizedTest
    @CsvSource({
            "2.14.1,    true",
            "2.13.0,    true",
            "2.15.0,    false",
            "2.17.1,    false",
            "2.12.1,    true",
            "2.12.2,    false",
            "2.12.4,    false",
            "2.4,       true",
            "2.3,       true",
            "2.3.1,     false",
            "2.3.2,     false",
            "2.0-beta9, true",
            "2.0-rc1,   true",
            "2.0,       true",
            "2.0-beta8, false",
            "1.2.17,    false"
    })
    void todaysRecordHasThreeRanges(String version, boolean affected) {
        assertThat(affectsAny(log4jCore("GHSA-jfh8-c2jp-5v3q.json"), version)).isEqualTo(affected);
    }

    /**
     * The oldest version said "introduced 0, fixed 2.15.0": every earlier version, including 2.12.2 and 2.3.1, which
     * today's record no longer lists. Known-when keeps both answers, each with its own date.
     */
    @ParameterizedTest
    @CsvSource({
            "2.14.1,    true",
            "2.12.2,    true",
            "2.3.1,     true",
            "2.0-beta8, true",
            "1.2.17,    true",
            "2.15.0,    false",
            "2.17.1,    false"
    })
    void theOldestVersionCoveredEverythingBelowTheFix(String version, boolean affected) {
        assertThat(affectsAny(log4jCore("GHSA-jfh8-c2jp-5v3q-a251e548.json"), version)).isEqualTo(affected);
    }

    /** {@code com.guicedee.services:log4j-core} in today's record: introduced 0, last_affected 1.2.1.2-jre17. */
    @ParameterizedTest
    @CsvSource({
            "1.0.10.0,      true",
            "1.2.1.2-jre17, true",
            "1.2.1.3,       false",
            "1.3,           false"
    })
    void lastAffectedIncludesItsOwnVersion(String version, boolean affected) {
        List<Map<String, Object>> entries =
                entries("GHSA-jfh8-c2jp-5v3q.json", "maven:com.guicedee.services:log4j-core");

        assertThat(affectsAny(entries, version)).isEqualTo(affected);
    }

    @Test
    void versionsMatchExactlyOrByEquality() {
        Map<String, Object> affected = json("{\"versions\":[\"1.0.0-custom\",\"2\"],\"ranges\":[]}");

        assertThat(AffectedMatcher.affects(affected, "1.0.0-custom", OTHER_KEY)).isTrue();
        assertThat(AffectedMatcher.affects(affected, "2", OTHER_KEY)).isTrue();
        assertThat(AffectedMatcher.affects(affected, "1.0.0", OTHER_KEY)).isFalse();
        assertThat(AffectedMatcher.affects(affected, "2.1", OTHER_KEY)).isFalse();
    }

    /** {@code "0"} is before every version, even one the comparator would put below {@code 0}. */
    @ParameterizedTest
    @CsvSource({
            "0,       true",
            "0.0.1,   true",
            "alpha,   true",
            "0.9.9,   true",
            "1.0,     false",
            "1.0.1,   false"
    })
    void introducedZeroIsTheBeginning(String version, boolean affected) {
        Map<String, Object> range = range("ECOSYSTEM", "{\"introduced\":\"0\"},{\"fixed\":\"1.0\"}");
        assertThat(AffectedMatcher.affects(range, version, OTHER_KEY)).isEqualTo(affected);
    }

    @ParameterizedTest
    @CsvSource({
            "0.9,   false",
            "1.0,   true",
            "1.4,   true",
            "1.5,   true",
            "1.5.1, false"
    })
    void lastAffectedIsTheLastVersionIncluded(String version, boolean affected) {
        assertThat(AffectedMatcher.affects(
                range("ECOSYSTEM", "{\"introduced\":\"1.0\"},{\"last_affected\":\"1.5\"}"), version, OTHER_KEY))
                .isEqualTo(affected);
    }

    @ParameterizedTest
    @CsvSource({
            "0.9, false",
            "1.0, true",
            "1.5, true",
            "2.0, false",
            "3.0, false"
    })
    void aLimitEndsTheRangeBelowIt(String version, boolean affected) {
        Map<String, Object> range = range("ECOSYSTEM", "{\"introduced\":\"1.0\"},{\"limit\":\"2.0\"}");
        assertThat(AffectedMatcher.affects(range, version, OTHER_KEY)).isEqualTo(affected);
    }

    @Test
    void anyLimitAboveTheVersionIsEnoughAndAStarIsInfinity() {
        Map<String, Object> twoLimits = range("ECOSYSTEM",
                "{\"introduced\":\"1.0\"},{\"limit\":\"2.0\"},{\"limit\":\"4.0\"}");
        Map<String, Object> star = range("ECOSYSTEM", "{\"introduced\":\"1.0\"},{\"limit\":\"*\"}");

        assertThat(AffectedMatcher.affects(twoLimits, "3.0", OTHER_KEY)).isTrue();
        assertThat(AffectedMatcher.affects(twoLimits, "4.0", OTHER_KEY)).isFalse();
        assertThat(AffectedMatcher.affects(star, "99.0", OTHER_KEY)).isTrue();
        assertThat(AffectedMatcher.affects(star, "0.9", OTHER_KEY)).isFalse();
    }

    /** SEMVER ranges are evaluated like ECOSYSTEM ones; the comparator ignores a leading {@code v}, as Go writes it. */
    @ParameterizedTest
    @CsvSource({
            "v1.2.0, true",
            "v1.3.9, true",
            "1.3.0,  true",
            "v1.4.0, false",
            "v1.1.9, false"
    })
    void semverRangesAcceptAVPrefix(String version, boolean affected) {
        Map<String, Object> range = range("SEMVER", "{\"introduced\":\"1.2.0\"},{\"fixed\":\"1.4.0\"}");

        assertThat(AffectedMatcher.affects(range, version, OTHER_KEY)).isEqualTo(affected);
    }

    /** The events are sorted before the walk, so their order in the record does not matter. */
    @ParameterizedTest
    @CsvSource({
            "1.1, true",
            "1.5, false",
            "2.1, true",
            "2.3, false"
    })
    void eventsAreSortedAndARangeCanOpenTwice(String version, boolean affected) {
        Map<String, Object> range = range("ECOSYSTEM",
                "{\"fixed\":\"2.2\"},{\"introduced\":\"2.0\"},{\"fixed\":\"1.2\"},{\"introduced\":\"1.0\"}");

        assertThat(AffectedMatcher.affects(range, version, OTHER_KEY)).isEqualTo(affected);
    }

    @ParameterizedTest
    @ValueSource(strings = {"GIT", "ecosystem", "Ecosystem", "SEMVER2", ""})
    void gitAndUnknownRangeTypesNeverMatch(String type) {
        assertThat(AffectedMatcher.affects(range(type, "{\"introduced\":\"0\"}"), "1.0", OTHER_KEY)).isFalse();
    }

    /** One range that cannot be read does not stop another from matching. */
    @Test
    void aGoodRangeStillMatchesBesideABrokenOne() {
        Map<String, Object> affected = json("{\"ranges\":["
                + "{\"type\":\"ECOSYSTEM\",\"events\":[{\"introduced\":1}]},"
                + "{\"type\":\"ECOSYSTEM\",\"events\":[{\"introduced\":\"1.0\"}]}],\"versions\":[7]}");

        assertThat(AffectedMatcher.affects(affected, "1.5", OTHER_KEY)).isTrue();
        assertThat(AffectedMatcher.affects(affected, "0.5", OTHER_KEY)).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "{}",
            "{\"versions\":\"1.0\"}",
            "{\"versions\":[1,true,null,{\"v\":\"1.0\"}]}",
            "{\"ranges\":{\"type\":\"ECOSYSTEM\"}}",
            "{\"ranges\":[\"ECOSYSTEM\",1,null,[]]}",
            "{\"ranges\":[{\"events\":[{\"introduced\":\"0\"}]}]}",
            "{\"ranges\":[{\"type\":7,\"events\":[{\"introduced\":\"0\"}]}]}",
            "{\"ranges\":[{\"type\":\"ECOSYSTEM\"}]}",
            "{\"ranges\":[{\"type\":\"ECOSYSTEM\",\"events\":{\"introduced\":\"0\"}}]}",
            "{\"ranges\":[{\"type\":\"ECOSYSTEM\",\"events\":[\"introduced\"]}]}",
            "{\"ranges\":[{\"type\":\"ECOSYSTEM\",\"events\":[{\"introduced\":\"0\",\"fixed\":\"2.0\"}]}]}",
            "{\"ranges\":[{\"type\":\"ECOSYSTEM\",\"events\":[{\"introduced\":\"0\"},{\"fixed\":2}]}]}",
            "{\"ranges\":[{\"type\":\"ECOSYSTEM\",\"events\":[{\"introduced\":\"0\"},{}]}]}",
            "{\"ranges\":[{\"type\":\"ECOSYSTEM\",\"events\":[{\"introduced\":\"0\"},{\"fixd\":\"2.0\"}]}]}",
            "{\"ranges\":[{\"type\":\"ECOSYSTEM\",\"events\":[{\"introduced\":null}]}]}",
            "{\"ranges\":[{\"type\":\"ECOSYSTEM\",\"events\":[]}]}",
            "{\"ranges\":[{\"type\":\"ECOSYSTEM\",\"events\":[{\"fixed\":\"2.0\"}]}]}"
    })
    void aMalformedShapeDoesNotMatchAndNeverThrows(String affected) {
        assertThat(AffectedMatcher.affects(json(affected), "1.0", OTHER_KEY)).isFalse();
    }

    @Test
    void noAffectedMatchesNothingButAVersionIsRequired() {
        assertThat(AffectedMatcher.affects(null, "1.0", OTHER_KEY)).isFalse();
        assertThatThrownBy(() -> AffectedMatcher.affects(Map.of(), null, OTHER_KEY))
                .isInstanceOf(NullPointerException.class);
    }

    private static final String GO_KEY = "golang:github.com/docker/docker";

    @Test
    void aGoBuildSuffixDoesNotHideAnAffectedVersion() {
        Map<String, Object> affected = range("ECOSYSTEM", "{\"introduced\":\"20.10.0\"},{\"fixed\":\"20.10.5\"}");
        assertThat(AffectedMatcher.affects(affected, "20.10.0+incompatible", GO_KEY)).isTrue();
        assertThat(AffectedMatcher.affects(affected, "v20.10.4+incompatible", GO_KEY)).isTrue();
        assertThat(AffectedMatcher.affects(affected, "20.10.5+incompatible", GO_KEY)).isFalse();
    }

    @Test
    void aSemverBuildSuffixDoesNotHideAnAffectedVersion() {
        Map<String, Object> affected = range("SEMVER", "{\"introduced\":\"1.0.0\"}");
        assertThat(AffectedMatcher.affects(affected, "1.0.0+build.5", OTHER_KEY)).isTrue();
    }

    @Test
    void aPlusStaysPartOfTheVersionInOtherEcosystems() {
        Map<String, Object> affected = range("ECOSYSTEM", "{\"introduced\":\"0\"},{\"fixed\":\"1.2.3-1+deb12u1\"}");
        assertThat(AffectedMatcher.affects(affected, "1.2.3-1+deb12u1", "maven:x:y")).isFalse();
        assertThat(AffectedMatcher.affects(affected, "1.2.2-1", "maven:x:y")).isTrue();
        // a package key that is not known (null) is not Go either
        assertThat(AffectedMatcher.affects(affected, "1.2.3-1+deb12u1", null)).isFalse();
        assertThat(AffectedMatcher.affects(affected, "1.2.2-1+deb12u1", null)).isTrue();
    }

    /** A Debian or Ubuntu package: its {@code deb:} key gives dpkg's order (the core's DebianVersionComparator). */
    private static final String DEB_KEY = "deb:openssl";

    /** A Debian security update: introduced 0, fixed 1.2.3-1+deb12u1. dpkg ranks 1.2.3-1 below its update. */
    @ParameterizedTest
    @CsvSource({
            "1.2.3-1,         true",
            "1.2.3-1~bpo11+1, true",
            "1.2.2-5,         true",
            "1.2.3-1+deb12u1, false",
            "1.2.3-2,         false",
            "1:1.0-1,         false"
    })
    void aDebianSecurityUpdateIsAboveTheVersionItPatches(String version, boolean affected) {
        Map<String, Object> range = range("ECOSYSTEM", "{\"introduced\":\"0\"},{\"fixed\":\"1.2.3-1+deb12u1\"}");
        assertThat(AffectedMatcher.affects(range, version, DEB_KEY)).isEqualTo(affected);
    }

    /** An Ubuntu security update: introduced 0, fixed 7.81.0-1ubuntu1.16. */
    @ParameterizedTest
    @CsvSource({
            "7.81.0-1,             true",
            "7.81.0-1ubuntu1.15,   true",
            "7.81.0-1ubuntu1.16,   false",
            "7.81.0-1ubuntu1.16.1, false"
    })
    void anUbuntuSecurityUpdateIsAboveTheVersionItPatches(String version, boolean affected) {
        Map<String, Object> range = range("ECOSYSTEM", "{\"introduced\":\"0\"},{\"fixed\":\"7.81.0-1ubuntu1.16\"}");
        assertThat(AffectedMatcher.affects(range, version, "deb:curl")).isEqualTo(affected);
    }

    @Test
    void debianEpochsAndTildesFollowDpkg() {
        Map<String, Object> epoch = range("ECOSYSTEM", "{\"introduced\":\"0\"},{\"fixed\":\"2:9.0.1378-2+deb12u1\"}");
        assertThat(AffectedMatcher.affects(epoch, "9.1.0-1", DEB_KEY)).isTrue();
        assertThat(AffectedMatcher.affects(epoch, "2:9.0.1378-2", DEB_KEY)).isTrue();
        assertThat(AffectedMatcher.affects(epoch, "3:1.0-1", DEB_KEY)).isFalse();
        Map<String, Object> tilde = range("ECOSYSTEM", "{\"introduced\":\"0\"},{\"fixed\":\"2.0\"}");
        assertThat(AffectedMatcher.affects(tilde, "2.0~1", DEB_KEY)).isTrue();
        assertThat(AffectedMatcher.affects(tilde, "2.0~rc1", DEB_KEY)).isTrue();
        assertThat(AffectedMatcher.affects(tilde, "2.0", DEB_KEY)).isFalse();
    }

    @Test
    void debianListedVersionsAndLimitsFollowDpkg() {
        assertThat(AffectedMatcher.affects(json("{\"versions\":[\"0:1.0-1\"]}"), "1.0-1", DEB_KEY)).isTrue();
        assertThat(AffectedMatcher.affects(json("{\"versions\":[\"1.0-1\"]}"), "1.0-1+deb12u1", DEB_KEY)).isFalse();
        Map<String, Object> limited = range("ECOSYSTEM", "{\"introduced\":\"0\"},{\"limit\":\"1.2.3-1+deb12u1\"}");
        assertThat(AffectedMatcher.affects(limited, "1.2.3-1", DEB_KEY)).isTrue();
        assertThat(AffectedMatcher.affects(limited, "1.2.3-1+deb12u1", DEB_KEY)).isFalse();
    }

    /** Only a {@code deb:} key gives dpkg's order; any other key, or none, keeps the core's general order. */
    @Test
    void thePackageKeyChoosesTheOrder() {
        Map<String, Object> range = range("ECOSYSTEM", "{\"introduced\":\"0\"},{\"fixed\":\"2.0\"}");
        assertThat(AffectedMatcher.affects(range, "2.0~1", DEB_KEY)).isTrue();
        assertThat(AffectedMatcher.affects(range, "2.0~1", "maven:x:y")).isFalse();
        assertThat(AffectedMatcher.affects(range, "2.0~1", OTHER_KEY)).isFalse();
        assertThat(AffectedMatcher.affects(range, "2.0~1", null)).isFalse();
        assertThat(AffectedMatcher.affects(range, "2.0~1", "debian")).isFalse();
    }

    @Test
    void aListedVersionMatchesWhenTheComparatorCallsItEqual() {
        assertThat(AffectedMatcher.affects(json("{\"versions\":[\"1.6.0\"]}"), "v1.6.0", GO_KEY)).isTrue();
        assertThat(AffectedMatcher.affects(json("{\"versions\":[\"1.0\"]}"), "1.0.0", "pypi:x")).isTrue();
        assertThat(AffectedMatcher.affects(json("{\"versions\":[\"20.10.0\"]}"), "20.10.0+incompatible", GO_KEY))
                .isTrue();
        assertThat(AffectedMatcher.affects(json("{\"versions\":[\"1.0\"]}"), "1.0.1", "pypi:x")).isFalse();
    }

    @Test
    void aListEntryTheComparatorCannotReadDoesNotMatchAndNeverThrows() {
        Map<String, Object> affected = json("{\"versions\":[\"\", \"1.0\"]}");
        assertThat(AffectedMatcher.affects(affected, "1.0.0", "pypi:x")).isTrue();
        assertThat(AffectedMatcher.affects(json("{\"versions\":[\"\"]}"), "1.0.0", "pypi:x")).isFalse();
        assertThat(AffectedMatcher.affects(json("{\"versions\":[\"1.0.0\"]}"), "", "pypi:x")).isFalse();
    }

    private static boolean affectsAny(List<Map<String, Object>> entries, String version) {
        return entries.stream().anyMatch(affected -> AffectedMatcher.affects(affected, version, LOG4J_CORE));
    }

    private static List<Map<String, Object>> log4jCore(String fixture) {
        return entries(fixture, LOG4J_CORE);
    }

    /** The stored {@code affected} of each entry of a fixture record for {@code packageKey}, as the parser keeps it. */
    static List<Map<String, Object>> entries(String fixture, String packageKey) {
        byte[] body = fixture(fixture);
        try {
            List<Map<String, Object>> entries = OsvRecordParser.observations(LedgerJson.read(body), "osv",
                            Observation.OBSERVED, Instant.parse("2026-11-16T02:40:00Z"), Sha256.hex(body), null)
                    .stream()
                    .filter(observation -> packageKey.equals(observation.packageKey()))
                    .map(Observation::affected)
                    .toList();
            assertThat(entries).isNotEmpty();
            return entries;
        } catch (LedgerRejectedException e) {
            throw new AssertionError(e);
        }
    }

    static byte[] fixture(String name) {
        try (InputStream in = AffectedMatcherTest.class.getResourceAsStream("/ledger/osv/" + name)) {
            if (in == null) {
                throw new IllegalStateException("no fixture " + name);
            }
            return in.readAllBytes();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** One range of the given type with the given events, and no versions. */
    private static Map<String, Object> range(String type, String events) {
        return json("{\"ranges\":[{\"type\":\"" + type + "\",\"events\":[" + events + "]}],\"versions\":[]}");
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> json(String text) {
        return (Map<String, Object>) CanonicalJson.parse(text);
    }
}
