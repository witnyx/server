package com.witnyx.cloud.ingest;

import tools.jackson.databind.JsonNode;

import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The upload's {@code metadata} part (upload contract, version 1; ruling 3). Every value here has passed the
 * contract's rules, so it can go into evidence as it is.
 *
 * @param environment   {@code ^[a-z0-9][a-z0-9-]{0,31}$}
 * @param event         {@code deploy} or {@code release}
 * @param commit        {@code ^[0-9a-f]{7,64}$}, or null
 * @param reportedAt    the CI's clock, reported by customer, or null
 * @param clientName    the uploading client's name, or null (then {@code clientVersion} is null too)
 * @param clientVersion the uploading client's version, or null
 * @param gaps          at most 100 earlier uploads that failed, in the order sent
 */
public record UploadMetadata(String environment, String event, String commit, Instant reportedAt,
                             String clientName, String clientVersion, List<UploadGap> gaps) {

    /** The most gaps one upload may report. */
    public static final int MAX_GAPS = 100;

    private static final String NAME_RULE = "^[a-z0-9][a-z0-9-]{0,31}$";
    private static final String COMMIT_RULE = "^[0-9a-f]{7,64}$";
    private static final String INSTANT_RULE =
            "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{1,9})?Z$";
    private static final String VERSION_RULE = "^[0-9A-Za-z.+-]{1,32}$";

    /** The rules above, without the anchors: {@code matches()} anchors, and {@code $} would allow a final newline. */
    private static final Pattern NAME = unanchored(NAME_RULE);
    private static final Pattern COMMIT = unanchored(COMMIT_RULE);
    private static final Pattern INSTANT = unanchored(INSTANT_RULE);
    private static final Pattern VERSION = unanchored(VERSION_RULE);
    private static final Pattern EVENT = Pattern.compile("deploy|release");
    private static final Pattern REASON = Pattern.compile("network|timeout|http_status|rate_limited|rejected|other");

    private static final Set<String> MEMBERS =
            Set.of("uploadVersion", "environment", "event", "commit", "reportedAt", "client", "gaps");
    private static final Set<String> CLIENT_MEMBERS = Set.of("name", "version");
    private static final Set<String> GAP_MEMBERS = Set.of("failedAt", "environment", "event", "commit", "reason");

    private static final String UNKNOWN_MEMBER = " has a member the contract does not define";

    public UploadMetadata {
        gaps = List.copyOf(gaps);
    }

    /**
     * Reads and checks the {@code metadata} part. The first rule broken decides: the document itself, then unknown
     * members, then the members in the contract's order ({@code uploadVersion}, {@code environment}, {@code event},
     * {@code commit}, {@code reportedAt}, {@code client}, {@code gaps}), and inside a gap unknown members first,
     * then {@code failedAt}, {@code environment}, {@code event}, {@code commit}, {@code reason}.
     *
     * @throws IngestException {@link IngestError#METADATA_INVALID}, with the member that broke the rule as
     *                         {@code field} (null for the document itself and for an unknown member at the top)
     *                         and fixed text for that rule; neither ever holds a value or an unknown member's name
     */
    public static UploadMetadata parse(byte[] json) {
        JsonNode root;
        try {
            root = StrictJson.read(json);
        } catch (IllegalArgumentException e) {
            if (StrictJson.TOO_MANY_VALUES.equals(e.getMessage())) {
                throw IngestErrors.tooManyValues(DeployController.METADATA);
            }
            throw invalid(null, "duplicate member".equals(e.getMessage())
                    ? "metadata must not repeat a member name in one object"
                    : "metadata must be one JSON value in UTF-8");
        }
        if (!root.isObject()) {
            throw invalid(null, "metadata must be a JSON object");
        }
        if (!MEMBERS.containsAll(root.propertyNames())) {
            throw invalid(null, "metadata" + UNKNOWN_MEMBER);
        }
        requireVersionOne(root.get("uploadVersion"));
        String environment = text(root, "environment", "environment", true, NAME, "a string matching " + NAME_RULE);
        String event = text(root, "event", "event", true, EVENT, "deploy or release");
        String commit = text(root, "commit", "commit", false, COMMIT, "a string matching " + COMMIT_RULE);
        Instant reportedAt = instant(root, "reportedAt", "reportedAt", false);

        String clientName = null;
        String clientVersion = null;
        JsonNode client = present(root.get("client"), "client");
        if (client != null) {
            if (!client.isObject()) {
                throw invalid("client", "client must be an object with the members name and version");
            }
            if (!CLIENT_MEMBERS.containsAll(client.propertyNames())) {
                throw invalid("client", "client" + UNKNOWN_MEMBER);
            }
            clientName = text(client, "name", "client.name", true, NAME, "a string matching " + NAME_RULE);
            clientVersion = text(client, "version", "client.version", true, VERSION,
                    "a string matching " + VERSION_RULE);
        }

        List<UploadGap> gaps = new ArrayList<>();
        JsonNode list = present(root.get("gaps"), "gaps");
        if (list != null) {
            if (!list.isArray() || list.size() > MAX_GAPS) {
                throw invalid("gaps", "gaps must be an array of at most " + MAX_GAPS + " objects");
            }
            for (int i = 0; i < list.size(); i++) {
                gaps.add(gap(list.get(i), "gaps[" + i + "]"));
            }
        }
        return new UploadMetadata(environment, event, commit, reportedAt, clientName, clientVersion, gaps);
    }

    private static UploadGap gap(JsonNode gap, String field) {
        if (!gap.isObject()) {
            throw invalid(field, field + " must be an object");
        }
        if (!GAP_MEMBERS.containsAll(gap.propertyNames())) {
            throw invalid(field, field + UNKNOWN_MEMBER);
        }
        Instant failedAt = instant(gap, "failedAt", field + ".failedAt", true);
        String environment = text(gap, "environment", field + ".environment", true, NAME,
                "a string matching " + NAME_RULE);
        String event = text(gap, "event", field + ".event", true, EVENT, "deploy or release");
        String commit = text(gap, "commit", field + ".commit", false, COMMIT, "a string matching " + COMMIT_RULE);
        String reason = text(gap, "reason", field + ".reason", true, REASON,
                "network, timeout, http_status, rate_limited, rejected or other");
        return new UploadGap(failedAt, environment, event, commit, reason);
    }

    private static void requireVersionOne(JsonNode version) {
        if (version == null) {
            throw invalid("uploadVersion", "uploadVersion is required");
        }
        present(version, "uploadVersion");
        if (!version.isIntegralNumber() || !version.canConvertToInt() || version.intValue() != 1) {
            throw invalid("uploadVersion", "uploadVersion must be the integer 1");
        }
    }

    /**
     * The member's string value, or null for an optional member that is absent.
     *
     * @param rule what the value must be, for the message: fixed text, never the value
     */
    private static String text(JsonNode object, String member, String field, boolean required, Pattern pattern,
                               String rule) {
        JsonNode value = present(object.get(member), field);
        if (value == null) {
            if (required) {
                throw invalid(field, field + " is required");
            }
            return null;
        }
        if (!value.isString() || !pattern.matcher(value.stringValue()).matches()) {
            throw invalid(field, field + " must be " + rule);
        }
        return value.stringValue();
    }

    /** A UTC instant: the contract's pattern, and a real date and time (so not 30 February). */
    private static Instant instant(JsonNode object, String member, String field, boolean required) {
        String rule = "a UTC instant matching " + INSTANT_RULE;
        String text = text(object, member, field, required, INSTANT, rule);
        if (text == null) {
            return null;
        }
        try {
            return Instant.parse(text);
        } catch (DateTimeParseException e) {
            throw invalid(field, field + " must be " + rule);
        }
    }

    /** The value, or null when the member is absent; a JSON {@code null} is refused, as the contract says. */
    private static JsonNode present(JsonNode value, String field) {
        if (value != null && value.isNull()) {
            throw invalid(field, field + " must not be null");
        }
        return value;
    }

    private static Pattern unanchored(String rule) {
        return Pattern.compile(rule.substring(1, rule.length() - 1));
    }

    private static IngestException invalid(String field, String message) {
        return new IngestException(IngestError.METADATA_INVALID, field, message);
    }
}
