package com.witnyx.cloud.ingest;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;
import static org.junit.jupiter.params.provider.Arguments.arguments;

/**
 * Every rule of the contract's metadata table, one case each. Each case asserts the error, the field and the exact
 * message, and that the message holds neither the offending value nor an unknown member's name.
 */
class UploadMetadataTest {

    private static final String NAME = "a string matching ^[a-z0-9][a-z0-9-]{0,31}$";
    private static final String COMMIT = "a string matching ^[0-9a-f]{7,64}$";
    private static final String INSTANT =
            "a UTC instant matching ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{1,9})?Z$";
    private static final String VERSION = "a string matching ^[0-9A-Za-z.+-]{1,32}$";
    private static final String REASONS = "network, timeout, http_status, rate_limited, rejected or other";
    private static final String UNKNOWN = " has a member the contract does not define";

    /** The three required members, as the start of an object's members. */
    private static final String REQUIRED = "'uploadVersion': 1, 'environment': 'production', 'event': 'deploy'";
    private static final String GAP =
            "{'failedAt': '2026-11-15T22:04:10Z', 'environment': 'production', 'event': 'deploy', 'reason': 'network'}";

    /** A JSON object with these members, written with single quotes, which are easier to read in Java. */
    private static byte[] json(String members) {
        return ("{" + members + "}").replace('\'', '"').getBytes(StandardCharsets.UTF_8);
    }

    private static IngestException refusal(byte[] metadata) {
        IngestException e = catchThrowableOfType(IngestException.class, () -> UploadMetadata.parse(metadata));
        assertThat(e).as("refused").isNotNull();
        assertThat(e.error()).isEqualTo(IngestError.METADATA_INVALID);
        return e;
    }

    @Test
    void theFullExampleIsRead() {
        UploadMetadata metadata = UploadMetadata.parse(json("""
                'uploadVersion': 1,
                'environment': 'production',
                'event': 'deploy',
                'commit': '4f2a9c1e8b7d6a5f4e3d2c1b0a9f8e7d6c5b4a39',
                'reportedAt': '2026-11-16T10:00:00.123456789Z',
                'client': {'name': 'witnyx', 'version': '0.5.0+build.7'},
                'gaps': [
                  {'failedAt': '2026-11-15T22:04:10Z', 'environment': 'production', 'event': 'deploy',
                   'commit': '0a1b2c3', 'reason': 'network'},
                  {'failedAt': '2026-11-15T23:00:00.5Z', 'environment': 'staging', 'event': 'release',
                   'reason': 'http_status'}
                ]"""));

        assertThat(metadata).isEqualTo(new UploadMetadata(
                "production", "deploy", "4f2a9c1e8b7d6a5f4e3d2c1b0a9f8e7d6c5b4a39",
                Instant.parse("2026-11-16T10:00:00.123456789Z"), "witnyx", "0.5.0+build.7",
                List.of(new UploadGap(Instant.parse("2026-11-15T22:04:10Z"), "production", "deploy", "0a1b2c3",
                                "network"),
                        new UploadGap(Instant.parse("2026-11-15T23:00:00.500Z"), "staging", "release", null,
                                "http_status"))));
    }

    @Test
    void theRequiredMembersAloneAreEnough() {
        UploadMetadata metadata = UploadMetadata.parse(json(REQUIRED));

        assertThat(metadata).isEqualTo(
                new UploadMetadata("production", "deploy", null, null, null, null, List.of()));
    }

    @Test
    void anEmptyListOfGapsAndEveryReasonAreAccepted() {
        String gaps = Stream.of("network", "timeout", "http_status", "rate_limited", "rejected", "other")
                .map(reason -> GAP.replace("network", reason))
                .collect(Collectors.joining(", "));

        assertThat(UploadMetadata.parse(json(REQUIRED + ", 'gaps': []")).gaps()).isEmpty();
        assertThat(UploadMetadata.parse(json(REQUIRED + ", 'gaps': [" + gaps + "]")).gaps())
                .extracting(UploadGap::reason)
                .containsExactly("network", "timeout", "http_status", "rate_limited", "rejected", "other");
    }

    @Test
    void aHundredGapsAreAccepted() {
        String gaps = IntStream.range(0, 100).mapToObj(i -> GAP).collect(Collectors.joining(", "));

        assertThat(UploadMetadata.parse(json(REQUIRED + ", 'gaps': [" + gaps + "]")).gaps()).hasSize(100);
    }

    /** {@code (metadata, field, message, offending text that the message must not hold)}. */
    static Stream<Arguments> brokenRules() {
        String hundredAndOne = IntStream.range(0, 101).mapToObj(i -> GAP).collect(Collectors.joining(", "));
        return Stream.of(
                arguments(json("'environment': 'production', 'event': 'deploy'"),
                        "uploadVersion", "uploadVersion is required", null),
                arguments(json("'uploadVersion': 2, 'environment': 'production', 'event': 'deploy'"),
                        "uploadVersion", "uploadVersion must be the integer 1", "2"),
                arguments(json("'uploadVersion': '1', 'environment': 'production', 'event': 'deploy'"),
                        "uploadVersion", "uploadVersion must be the integer 1", null),
                arguments(json("'uploadVersion': 1.0, 'environment': 'production', 'event': 'deploy'"),
                        "uploadVersion", "uploadVersion must be the integer 1", "1.0"),
                arguments(json("'uploadVersion': null, 'environment': 'production', 'event': 'deploy'"),
                        "uploadVersion", "uploadVersion must not be null", null),
                arguments(json("'uploadVersion': 1, 'event': 'deploy'"),
                        "environment", "environment is required", null),
                arguments(json("'uploadVersion': 1, 'environment': 'Production', 'event': 'deploy'"),
                        "environment", "environment must be " + NAME, "Production"),
                arguments(json("'uploadVersion': 1, 'environment': 'production-x\\n', 'event': 'deploy'"),
                        "environment", "environment must be " + NAME, "production-x"),
                arguments(json("'uploadVersion': 1, 'environment': '" + "e".repeat(33) + "', 'event': 'deploy'"),
                        "environment", "environment must be " + NAME, "eeeeeeeeee"),
                arguments(json("'uploadVersion': 1, 'environment': 7, 'event': 'deploy'"),
                        "environment", "environment must be " + NAME, "7"),
                arguments(json("'uploadVersion': 1, 'environment': null, 'event': 'deploy'"),
                        "environment", "environment must not be null", null),
                arguments(json("'uploadVersion': 1, 'environment': 'production'"),
                        "event", "event is required", null),
                arguments(json("'uploadVersion': 1, 'environment': 'production', 'event': 'rollback'"),
                        "event", "event must be deploy or release", "rollback"),
                arguments(json(REQUIRED + ", 'commit': 'ABCDEF1'"),
                        "commit", "commit must be " + COMMIT, "ABCDEF1"),
                arguments(json(REQUIRED + ", 'commit': 'abc12'"),
                        "commit", "commit must be " + COMMIT, "abc12"),
                arguments(json(REQUIRED + ", 'commit': null"),
                        "commit", "commit must not be null", null),
                arguments(json(REQUIRED + ", 'reportedAt': '2026-11-16T10:00:00+01:00'"),
                        "reportedAt", "reportedAt must be " + INSTANT, "+01:00"),
                arguments(json(REQUIRED + ", 'reportedAt': '2026-11-16 10:00:00Z'"),
                        "reportedAt", "reportedAt must be " + INSTANT, "2026-11-16 10"),
                arguments(json(REQUIRED + ", 'reportedAt': '2026-02-30T10:00:00Z'"),
                        "reportedAt", "reportedAt must be " + INSTANT, "2026-02-30"),
                arguments(json(REQUIRED + ", 'reportedAt': '2026-11-16T10:00:00.1234567891Z'"),
                        "reportedAt", "reportedAt must be " + INSTANT, "1234567891"),
                arguments(json(REQUIRED + ", 'reportedAt': 1763287200"),
                        "reportedAt", "reportedAt must be " + INSTANT, "1763287200"),
                arguments(json(REQUIRED + ", 'client': 'witnyx 0.5.0'"),
                        "client", "client must be an object with the members name and version", "witnyx"),
                arguments(json(REQUIRED + ", 'client': null"),
                        "client", "client must not be null", null),
                arguments(json(REQUIRED + ", 'client': {'name': 'witnyx', 'version': '1', 'token': 'wxk_x'}"),
                        "client", "client" + UNKNOWN, "token"),
                arguments(json(REQUIRED + ", 'client': {'version': '0.5.0'}"),
                        "client.name", "client.name is required", null),
                arguments(json(REQUIRED + ", 'client': {'name': 'Witnyx', 'version': '0.5.0'}"),
                        "client.name", "client.name must be " + NAME, "Witnyx"),
                arguments(json(REQUIRED + ", 'client': {'name': 'witnyx'}"),
                        "client.version", "client.version is required", null),
                arguments(json(REQUIRED + ", 'client': {'name': 'witnyx', 'version': '0.5.0 beta'}"),
                        "client.version", "client.version must be " + VERSION, "0.5.0 beta"),
                arguments(json(REQUIRED + ", 'client': {'name': 'witnyx', 'version': null}"),
                        "client.version", "client.version must not be null", null),
                arguments(json(REQUIRED + ", 'gaps': {'0': " + GAP + "}"),
                        "gaps", "gaps must be an array of at most 100 objects", null),
                arguments(json(REQUIRED + ", 'gaps': [" + hundredAndOne + "]"),
                        "gaps", "gaps must be an array of at most 100 objects", "101"),
                arguments(json(REQUIRED + ", 'gaps': null"),
                        "gaps", "gaps must not be null", null),
                arguments(json(REQUIRED + ", 'gaps': [" + GAP + ", 'network']"),
                        "gaps[1]", "gaps[1] must be an object", "network"),
                arguments(json(REQUIRED + ", 'gaps': [" + GAP.replace("}", ", 'token': 'wxk_x'}") + "]"),
                        "gaps[0]", "gaps[0]" + UNKNOWN, "token"),
                arguments(json(REQUIRED + ", 'gaps': [" + GAP.replace("'failedAt': '2026-11-15T22:04:10Z', ", "")
                                + "]"),
                        "gaps[0].failedAt", "gaps[0].failedAt is required", null),
                arguments(json(REQUIRED + ", 'gaps': [" + GAP.replace("22:04:10Z", "22:04:10") + "]"),
                        "gaps[0].failedAt", "gaps[0].failedAt must be " + INSTANT, "22:04:10"),
                arguments(json(REQUIRED + ", 'gaps': [" + GAP.replace("'2026-11-15T22:04:10Z'", "null") + "]"),
                        "gaps[0].failedAt", "gaps[0].failedAt must not be null", null),
                arguments(json(REQUIRED + ", 'gaps': [" + GAP + ", "
                                + GAP.replace("'environment': 'production'", "'environment': 'PROD'") + "]"),
                        "gaps[1].environment", "gaps[1].environment must be " + NAME, "PROD"),
                arguments(json(REQUIRED + ", 'gaps': [" + GAP.replace("'event': 'deploy'", "'event': 'build'") + "]"),
                        "gaps[0].event", "gaps[0].event must be deploy or release", "build"),
                arguments(json(REQUIRED + ", 'gaps': [" + GAP.replace("}", ", 'commit': 'xyz1234'}") + "]"),
                        "gaps[0].commit", "gaps[0].commit must be " + COMMIT, "xyz1234"),
                arguments(json(REQUIRED + ", 'gaps': [" + GAP.replace(", 'reason': 'network'", "") + "]"),
                        "gaps[0].reason", "gaps[0].reason is required", null),
                arguments(json(REQUIRED + ", 'gaps': [" + GAP.replace("'network'", "'dns failure'") + "]"),
                        "gaps[0].reason", "gaps[0].reason must be " + REASONS, "dns failure"),
                arguments(json(REQUIRED + ", 'apiKey': 'wxk_0123456789abcdef'"),
                        null, "metadata" + UNKNOWN, "apiKey"),
                arguments(json(REQUIRED + ", 'Environment': 'production'"),
                        null, "metadata" + UNKNOWN, "Environment"),
                arguments(json(REQUIRED + ", 'environment': 'staging'"),
                        null, "metadata must not repeat a member name in one object", "staging"),
                arguments(json(REQUIRED + ", 'gaps': [" + GAP.replace("}", ", 'reason': 'other'}") + "]"),
                        null, "metadata must not repeat a member name in one object", null),
                arguments(json(REQUIRED + ", 'commit': "),
                        null, "metadata must be one JSON value in UTF-8", null),
                arguments("{} trailing-secret".getBytes(StandardCharsets.UTF_8),
                        null, "metadata must be one JSON value in UTF-8", "trailing-secret"),
                arguments(new byte[0],
                        null, "metadata must be one JSON value in UTF-8", null),
                arguments("{\"uploadVersion\": 1}".getBytes(StandardCharsets.UTF_16LE),
                        null, "metadata must be one JSON value in UTF-8", null),
                arguments("[\"production\"]".getBytes(StandardCharsets.UTF_8),
                        null, "metadata must be a JSON object", "production"));
    }

    @ParameterizedTest
    @MethodSource("brokenRules")
    void aBrokenRuleIsRefusedNamingTheFieldButNeverTheValue(byte[] metadata, String field, String message,
                                                            String offending) {
        IngestException e = refusal(metadata);

        assertThat(e.field()).isEqualTo(field);
        assertThat(e.getMessage()).isEqualTo(message);
        if (offending != null) {
            assertThat(e.getMessage()).doesNotContain(offending);
        }
    }

    /** The first rule broken decides: unknown members before the members, and the members in the contract's order. */
    @Test
    void theFirstBrokenRuleDecides() {
        assertThat(refusal(json("'uploadVersion': 2, 'environment': 'Prod', 'extra': 1")).field()).isNull();
        assertThat(refusal(json("'uploadVersion': 2, 'environment': 'Prod'")).field()).isEqualTo("uploadVersion");
        assertThat(refusal(json("'uploadVersion': 1, 'environment': 'Prod', 'event': 'x'")).field())
                .isEqualTo("environment");
        assertThat(refusal(json(REQUIRED + ", 'gaps': [" + GAP.replace("'network'", "'x'") + ", 'not a gap']"))
                .field()).isEqualTo("gaps[0].reason");
    }
}
