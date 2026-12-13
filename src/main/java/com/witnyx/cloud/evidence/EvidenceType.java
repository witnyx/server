package com.witnyx.cloud.evidence;

/** The kinds of evidence entry (spec section 6.1). Later plans add constants; wire names never change. */
public enum EvidenceType {

    /** The archiver stored a source's body. */
    SOURCE_SNAPSHOT("source_snapshot"),

    /** The archiver received no body from a source after every attempt. */
    SOURCE_UNAVAILABLE("source_unavailable"),

    /** A customer's CI uploaded a deploy or a release of one service: its SBOM, its metadata and maybe a report. */
    DEPLOY("deploy"),

    /** An upload reported an earlier upload that failed in the CI (spec section 7); written before its deploy. */
    UPLOAD_GAP_REPORTED("upload_gap_reported"),

    /** The radar found a vulnerability that affects a component of a service's current production deploy. */
    FINDING_OPENED("finding_opened"),

    /** A deploy's own report marks a finding not affected, a decision a person approved in the CLI. */
    NOT_AFFECTED_RECORDED("not_affected_recorded"),

    /** One alert email went to one recipient, with the SMTP server's answer. */
    ALERT_SENT("alert_sent"),

    /** A person acknowledged a finding through the signed link of an alert email. */
    ALERT_ACKNOWLEDGED("alert_acknowledged"),

    /** A later deploy still has the finding's package, and no deployed version of it is affected any more. */
    FIXED("fixed"),

    /** A later deploy no longer has the finding's package. */
    REMOVED("removed"),

    /** A dossier was exported; the subject names its scope by ids and times and carries the hash of its checksums. */
    EXPORT("export"),

    /**
     * A later deploy still runs the version a finding was opened on, and the ledger no longer reads that version as
     * affected: what is known changed, not the deploy (issue #16). Not a fix.
     */
    NOT_APPLICABLE("not_applicable");

    private final String wireName;

    EvidenceType(String wireName) {
        this.wireName = wireName;
    }

    /** The name written into the canonical text and the {@code type} column. */
    public String wireName() {
        return wireName;
    }

    public static EvidenceType fromWireName(String wireName) {
        for (EvidenceType type : values()) {
            if (type.wireName.equals(wireName)) {
                return type;
            }
        }
        throw new IllegalArgumentException("unknown evidence type");
    }
}
