package com.witnyx.cloud.ingest;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The error table of the upload contract is wire format: these codes and statuses never change. */
class IngestErrorTest {

    @ParameterizedTest
    @CsvSource({
            "UNAUTHORIZED,         401, unauthorized",
            "NOT_MULTIPART,        415, not_multipart",
            "UNKNOWN_PART,         400, unknown_part",
            "METADATA_MISSING,     400, metadata_missing",
            "SBOM_MISSING,         400, sbom_missing",
            "METADATA_INVALID,     400, metadata_invalid",
            "SBOM_NOT_PARSED,      400, sbom_not_parsed",
            "SBOM_UNSUPPORTED,     400, sbom_unsupported",
            "SBOM_EMPTY,           400, sbom_empty",
            "REPORT_NOT_JSON,      400, report_not_json",
            "REPORT_NOT_V1,        400, report_not_v1",
            "REPORT_SBOM_MISMATCH, 400, report_sbom_mismatch",
            "TOO_LARGE,            413, too_large",
            "RATE_LIMITED,         429, rate_limited",
            "INTERNAL,             500, internal"})
    void eachCodeHasTheContractsStatus(IngestError error, int status, String code) {
        assertThat(error.status()).isEqualTo(status);
        assertThat(error.code()).isEqualTo(code);
    }

    @Test
    void theContractHasExactlyTheseCodes() {
        assertThat(Arrays.stream(IngestError.values()).map(IngestError::code)).containsExactly(
                "unauthorized", "not_multipart", "unknown_part", "metadata_missing", "sbom_missing",
                "metadata_invalid", "sbom_not_parsed", "sbom_unsupported", "sbom_empty", "report_not_json",
                "report_not_v1", "report_sbom_mismatch", "too_large", "rate_limited", "internal");
    }

    @ParameterizedTest
    @EnumSource(IngestError.class)
    void anExceptionCarriesTheFixedMessageAndNoField(IngestError error) {
        IngestException e = new IngestException(error);

        assertThat(e.error()).isEqualTo(error);
        assertThat(e.field()).isNull();
        assertThat(e.getMessage()).isEqualTo(error.message()).isNotBlank();
        assertThat(e.getCause()).isNull();
    }

    @Test
    void aMetadataErrorMayNameTheFieldAndTheRule() {
        IngestException e = new IngestException(IngestError.METADATA_INVALID, "gaps[3].reason", "a rule");

        assertThat(e.field()).isEqualTo("gaps[3].reason");
        assertThat(e.getMessage()).isEqualTo("a rule");
    }

    @Test
    void aPartTooLargeHasAMessageButNoField() {
        IngestException e = new IngestException(IngestError.TOO_LARGE, null, "the sbom part is too large");

        assertThat(e.error()).isEqualTo(IngestError.TOO_LARGE);
        assertThat(e.field()).isNull();
        assertThat(e.getMessage()).isEqualTo("the sbom part is too large");
    }

    @Test
    void onlyMetadataInvalidNamesAField() {
        assertThatThrownBy(() -> new IngestException(IngestError.SBOM_EMPTY, "sbom", "a rule"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("only metadata_invalid names a field");
    }

    /**
     * Plan C5B1, rulings W15 and W20: a part over its value cap is {@code too_large}; its message names the part, and
     * its field stays null, as the contract has it.
     */
    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "metadata | the metadata holds more values than the service accepts",
            "sbom     | the SBOM holds more values than the service accepts",
            "report   | the report holds more values than the service accepts"})
    void aPartOverItsValueCapIsTooLargeAndItsMessageNamesThePart(String part, String message) {
        IngestException e = IngestErrors.tooManyValues(part);

        assertThat(e.error()).isEqualTo(IngestError.TOO_LARGE);
        assertThat(e.field()).isNull();
        assertThat(e.getMessage()).isEqualTo(message);
        assertThat(e.getCause()).isNull();
    }

    @Test
    void onlyThePartsOfAnUploadHaveAValueCapMessage() {
        assertThatThrownBy(() -> IngestErrors.tooManyValues("notes")).isInstanceOf(IllegalArgumentException.class);
    }
}
