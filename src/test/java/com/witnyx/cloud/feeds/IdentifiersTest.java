package com.witnyx.cloud.feeds;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.lang.reflect.Field;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Every pattern is matched against the whole value, so a valid identifier followed or preceded by anything, a
 * path separator, a query or a line break included, is refused.
 */
class IdentifiersTest {

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "CVE           | CVE-2021-44228",
            "CVE           | CVE-1999-0001",
            "CVE           | CVE-2024-1234567",
            "GHSA          | GHSA-jfh8-c2jp-5v3q",
            "GHSA          | GHSA-2222-3333-4444",
            "EUVD          | EUVD-2021-34768",
            "EUVD          | EUVD-2025-1",
            "OSV_ID        | GHSA-jfh8-c2jp-5v3q",
            "OSV_ID        | PYSEC-2021-19",
            "OSV_ID        | GO-2022-0001",
            "OSV_ID        | RUSTSEC-2021-0093",
            "OSV_ID        | DLA-3022-1",
            "OSV_ID        | MAL-2024-1:x.y",
            "GIT_COMMIT    | 2dd57cfafb7bfc237b22d9cb0749fe44923d8c3f",
            "ADVISORY_PATH | advisories/github-reviewed/2021/12/GHSA-jfh8-c2jp-5v3q/GHSA-jfh8-c2jp-5v3q.json",
            "ADVISORY_PATH | advisories/unreviewed/2024/01/GHSA-2222-3333-4444/GHSA-2222-3333-4444.json",
            "REPOSITORY    | cisagov/kev-data",
            "REPOSITORY    | github/advisory-database",
            "REPOSITORY    | a/b.c_d-e",
            "TIMESTAMP     | 2025-01-27T22:38:50Z",
            "TIMESTAMP     | 2025-01-27T22:38:50.1Z",
            "TIMESTAMP     | 2025-01-27T22:38:50.123456789Z"})
    void acceptsTheValuesItIsFor(String name, String value) {
        assertThat(Identifiers.require(pattern(name), value, name)).isEqualTo(value);
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "CVE           | cve-2021-44228",
            "CVE           | CVE-2021-442",
            "CVE           | CVE-21-44228",
            "CVE           | CVE-2021-44228/../x",
            "CVE           | CVE-2021-44228?x=1",
            "CVE           | ' CVE-2021-44228'",
            "CVE           | CVE-2021-12345678901234567890",
            "GHSA          | GHSA-JFH8-C2JP-5V3Q",
            "GHSA          | GHSA-jfh8-c2jp-5v3a",
            "GHSA          | GHSA-jfh8-c2jp",
            "GHSA          | ghsa-jfh8-c2jp-5v3q",
            "EUVD          | EUVD-2021-",
            "EUVD          | euvd-2021-34768",
            "OSV_ID        | 1PYSEC-2021-19",
            "OSV_ID        | G",
            "OSV_ID        | GO/2022",
            "OSV_ID        | GO-2022 0001",
            "OSV_ID        | ..",
            "OSV_ID        | GO%2F2022",
            "GIT_COMMIT    | 2DD57CFAFB7BFC237B22D9CB0749FE44923D8C3F",
            "GIT_COMMIT    | 2dd57cf",
            "GIT_COMMIT    | 2dd57cfafb7bfc237b22d9cb0749fe44923d8c3f0",
            "ADVISORY_PATH | advisories/github-reviewed/2021/12/GHSA-jfh8-c2jp-5v3q/GHSA-2222-3333-4444.json",
            "ADVISORY_PATH | advisories/other/2021/12/GHSA-jfh8-c2jp-5v3q/GHSA-jfh8-c2jp-5v3q.json",
            "ADVISORY_PATH | /advisories/github-reviewed/2021/12/GHSA-jfh8-c2jp-5v3q/GHSA-jfh8-c2jp-5v3q.json",
            "ADVISORY_PATH | advisories/github-reviewed/2021/12/../GHSA-jfh8-c2jp-5v3q/GHSA-jfh8-c2jp-5v3q.json",
            "ADVISORY_PATH | advisories/github-reviewed/21/12/GHSA-jfh8-c2jp-5v3q/GHSA-jfh8-c2jp-5v3q.json",
            "REPOSITORY    | cisagov",
            "REPOSITORY    | cisagov/kev-data/extra",
            "REPOSITORY    | evil.example@cisagov/kev-data",
            "REPOSITORY    | cisagov/kev data",
            "REPOSITORY    | a234567890123456789012345678901234567890/x",
            "TIMESTAMP     | 2025-01-27T22:38:50",
            "TIMESTAMP     | 2025-01-27T22:38:50+00:00",
            "TIMESTAMP     | 2025-01-27 22:38:50Z",
            "TIMESTAMP     | 2025-01-27T22:38:50.Z",
            "TIMESTAMP     | 2025-01-27T22:38:50.1234567890Z"})
    void refusesAnythingElseWithoutQuotingIt(String name, String value) {
        assertThatThrownBy(() -> Identifiers.require(pattern(name), value, "test value"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("not a valid test value");
    }

    @Test
    void aLineBreakAfterAValidValueIsRefused() {
        assertThatThrownBy(() -> Identifiers.require(Identifiers.CVE, "CVE-2021-44228\n", "CVE ID"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("not a valid CVE ID");
    }

    @Test
    void nullIsRefused() {
        assertThatThrownBy(() -> Identifiers.require(Identifiers.GHSA, null, "GHSA ID"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("not a valid GHSA ID");
    }

    private static Pattern pattern(String name) {
        try {
            Field field = Identifiers.class.getField(name);
            return (Pattern) field.get(null);
        } catch (ReflectiveOperationException e) {
            throw new AssertionError("no pattern " + name, e);
        }
    }
}
