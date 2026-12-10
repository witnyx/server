package com.witnyx.cloud.dossier;

import java.util.Objects;

/**
 * One ledger row a finding was opened on, as its {@code finding_opened} entry names it.
 *
 * @param source    the ledger source, such as {@code osv}
 * @param record    the source's record id
 * @param systemSeq the system-chain entry that recorded the document
 */
public record BasisRef(String source, String record, long systemSeq) {

    public BasisRef {
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(record, "record");
    }
}
