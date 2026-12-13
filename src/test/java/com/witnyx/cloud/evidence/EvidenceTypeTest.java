package com.witnyx.cloud.evidence;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class EvidenceTypeTest {

    /**
     * The spec's names, in the order the plans added them: C1's two, C2's two, C3's six, C4's one, then
     * {@code not_applicable} (issue #16).
     */
    @Test
    void wireNamesAreTheSpecNames() {
        assertThat(Arrays.stream(EvidenceType.values()).map(EvidenceType::wireName)).containsExactly(
                "source_snapshot", "source_unavailable", "deploy", "upload_gap_reported",
                "finding_opened", "not_affected_recorded", "alert_sent", "alert_acknowledged", "fixed", "removed",
                "export", "not_applicable");
    }

    @ParameterizedTest
    @EnumSource(EvidenceType.class)
    void fromWireNameFindsEveryType(EvidenceType type) {
        assertThat(EvidenceType.fromWireName(type.wireName())).isEqualTo(type);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"SOURCE_SNAPSHOT", "Source_Snapshot", "source-snapshot", "DEPLOY", "upload-gap-reported",
            "finding-opened", "FIXED", "alert-sent", "EXPORT"})
    void fromWireNameRefusesAnythingElse(String wireName) {
        assertThatThrownBy(() -> EvidenceType.fromWireName(wireName))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("unknown evidence type");
    }
}
