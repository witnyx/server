package com.witnyx.cloud.ledger;

import com.witnyx.core.feeds.osv.OsvAffected;
import com.witnyx.core.feeds.osv.OsvVulnerability;
import com.witnyx.core.sbom.Purl;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Ruling 28: {@code <purl type>:<OSV package name>}, the same package the core's OSV matching names. */
class PackageKeyTest {

    @ParameterizedTest
    @CsvSource({
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1, maven:org.apache.logging.log4j:log4j-core",
            "pkg:npm/lodash@4.17.20,                               npm:lodash",
            "pkg:npm/%40angular/core@17.0.0,                       npm:@angular/core",
            "pkg:pypi/Django_Rest_Framework@3.0.0,                 pypi:django-rest-framework",
            "pkg:golang/github.com/gin-gonic/gin@v1.6.0,           golang:github.com/gin-gonic/gin",
            "pkg:composer/laravel/framework@8.0.0,                 composer:laravel/framework",
            "pkg:cargo/tokio@1.0.0,                                cargo:tokio",
            "pkg:nuget/Newtonsoft.Json@12.0.1,                     nuget:Newtonsoft.Json",
            "pkg:gem/rails@6.0.0,                                  gem:rails",
            "pkg:deb/debian/openssl@1.1.1n-0,                      deb:openssl",
            "pkg:maven/org.apache.logging.log4j/log4j-core,        maven:org.apache.logging.log4j:log4j-core"
    })
    void aPackageUrlGivesItsTypeAndOsvName(String purl, String key) {
        assertThat(PackageKey.of(Purl.parse(purl))).contains(key);
    }

    @Test
    void theVersionQualifiersAndSubpathAreIgnored() {
        Optional<String> key = PackageKey.of(Purl.parse("pkg:npm/lodash@4.17.20"));

        assertThat(PackageKey.of(Purl.parse("pkg:npm/lodash@4.17.21"))).isEqualTo(key);
        assertThat(PackageKey.of(Purl.parse("pkg:npm/lodash"))).isEqualTo(key);
        assertThat(PackageKey.of(Purl.parse("pkg:npm/lodash@4.17.20?arch=x86#lib"))).isEqualTo(key);
    }

    @ParameterizedTest
    @CsvSource({
            "Maven,      org.apache.logging.log4j:log4j-core, maven:org.apache.logging.log4j:log4j-core",
            "npm,        @angular/core,                       npm:@angular/core",
            "PyPI,       Django_Rest_Framework,               pypi:django-rest-framework",
            "Go,         github.com/gin-gonic/gin,            golang:github.com/gin-gonic/gin",
            "NuGet,      Newtonsoft.Json,                     nuget:Newtonsoft.Json",
            "crates.io,  tokio,                               cargo:tokio",
            "RubyGems,   rails,                               gem:rails",
            "Packagist,  laravel/framework,                   composer:laravel/framework",
            "Pub,        http,                                pub:http",
            "Hex,        phoenix,                             hex:phoenix",
            "SwiftURL,   github.com/apple/swift-nio,          swift:github.com/apple/swift-nio",
            "cran,       ggplot2,                             cran:ggplot2",
            "' maven ',  org.example:lib,                     maven:org.example:lib",
            "MAVEN,      org.example:lib,                     maven:org.example:lib",
            "Maven:https://maven.google.com, androidx.core:core, maven:androidx.core:core"
    })
    void anEcosystemAndNameGiveTheTypeOfTheEcosystemsBaseName(String ecosystem, String name, String key) {
        assertThat(PackageKey.ofOsv(ecosystem, name, null)).contains(key);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"Debian:12", "Alpine:v3.20", "Ubuntu:22.04:LTS", "Linux", "OSS-Fuzz", "GIT", "Bitnami",
            "go-lang", "pypi2"})
    void anEcosystemTheTableLacksGivesNoKey(String ecosystem) {
        assertThat(PackageKey.ofOsv(ecosystem, "openssl", null)).isEmpty();
    }

    @Test
    void aParsablePurlWinsOverTheEcosystemAndName() {
        assertThat(PackageKey.ofOsv("Maven", "org.example:lib", "pkg:npm/lodash")).contains("npm:lodash");
        assertThat(PackageKey.ofOsv(null, null, "pkg:maven/org.example/lib")).contains("maven:org.example:lib");
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "lodash", "npm/lodash", "pkg:npm", "pkg:/lodash", "pkg:npm/%zz"})
    void aPurlThatDoesNotParseFallsBackToTheEcosystemAndName(String purl) {
        assertThat(PackageKey.ofOsv("npm", "lodash", purl)).contains("npm:lodash");
    }

    @Test
    void noNameGivesNoKey() {
        assertThat(PackageKey.ofOsv("npm", null, null)).isEmpty();
        assertThat(PackageKey.ofOsv("npm", "", null)).isEmpty();
        assertThat(PackageKey.ofOsv(null, null, null)).isEmpty();
    }

    @Test
    void aKeyThatCouldNotBeStoredIsEmpty() {
        String nul = "lo" + (char) 0 + "dash";
        String loneSurrogate = "lo" + (char) 0xD800 + "dash";

        assertThat(PackageKey.ofOsv("npm", nul, null)).isEmpty();
        assertThat(PackageKey.ofOsv("npm", loneSurrogate, null)).isEmpty();
        assertThat(PackageKey.of(Purl.parse("pkg:npm/lo%00dash@1.0.0"))).isEmpty();
        assertThat(PackageKey.ofOsv("npm", "x", "pkg:npm/lo%00dash")).isEmpty();
    }

    @Test
    void aKeyIsAtMost2048Utf8Bytes() {
        String fits = "a".repeat(PackageKey.MAX_BYTES - "npm:".length());
        String eAcute = String.valueOf((char) 0xE9);

        assertThat(PackageKey.ofOsv("npm", fits, null)).contains("npm:" + fits);
        assertThat(PackageKey.ofOsv("npm", fits + "a", null)).isEmpty();
        assertThat(PackageKey.ofOsv("npm", fits.substring(1) + eAcute, null)).isEmpty();
        assertThat(PackageKey.ofOsv("npm", fits.substring(2) + eAcute, null))
                .contains("npm:" + fits.substring(2) + eAcute);
    }

    @Test
    void aNullPurlIsRefused() {
        assertThatThrownBy(() -> PackageKey.of(null)).isInstanceOf(NullPointerException.class);
    }

    /**
     * The agreement the header asks for: for each pair of a package URL and an OSV {@code affected} entry, the core's
     * {@code fixedVersionFor} finds the entry's fixed version exactly when the two keys are equal. Each row gives the
     * expected answer, so a change on either side fails here.
     */
    @ParameterizedTest
    @CsvSource(nullValues = "-", value = {
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1, Maven, org.apache.logging.log4j:log4j-core, -, true",
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1, Maven, org.apache.logging.log4j:log4j-api, -, false",
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1, Maven, log4j-core, -, false",
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1, npm, org.apache.logging.log4j:log4j-core, -, false",
            "pkg:maven/org.example/lib@1.0, -, -, pkg:maven/org.example/lib, true",
            "pkg:maven/org.example/lib@1.0, -, -, pkg:maven/org.example/api, false",
            "pkg:npm/lodash@4.17.20, npm, lodash, -, true",
            "pkg:npm/lodash@4.17.20, Maven, lodash, -, false",
            "pkg:npm/lodash@4.17.20, npm, lodash, pkg:npm/underscore, false",
            "pkg:npm/lodash@4.17.20, npm, lodash, not-a-purl, true",
            "pkg:npm/lodash@4.17.20, npm, -, -, false",
            "pkg:npm/%40angular/core@17.0.0, npm, @angular/core, -, true",
            "pkg:npm/%40angular/core@17.0.0, npm, core, -, false",
            "pkg:npm/%40angular/core@17.0.0, -, -, pkg:npm/%40angular/core, true",
            "pkg:pypi/django-rest-framework@3.0.0, PyPI, Django_Rest_Framework, -, true",
            "pkg:pypi/django@4.2.0, PyPI, flask, -, false",
            "pkg:golang/github.com/gin-gonic/gin@v1.6.0, Go, github.com/gin-gonic/gin, -, true",
            "pkg:golang/github.com/gin-gonic/gin@v1.6.0, Go, github.com/gin-gonic/contrib, -, false",
            "pkg:composer/laravel/framework@8.0.0, Packagist, laravel/framework, -, true",
            "pkg:cargo/tokio@1.0.0, crates.io, tokio, -, true",
            "pkg:nuget/Newtonsoft.Json@12.0.1, NuGet, Newtonsoft.Json, -, true",
            "pkg:gem/rails@6.0.0, RubyGems, rails, -, true",
            "pkg:gem/rails@6.0.0, RubyGems, rack, -, false"
    })
    void theCoreFindsAFixExactlyWhenTheKeysAreEqual(String purl, String ecosystem, String name, String affectedPurl,
                                                    boolean expected) {
        Purl component = Purl.parse(purl);
        OsvVulnerability vulnerability = new OsvVulnerability("GHSA-test", List.of(), null, List.of(),
                List.of(new OsvAffected(ecosystem, name, affectedPurl, List.of("999.0.0"))));
        Optional<String> osvKey = PackageKey.ofOsv(ecosystem, name, affectedPurl);

        boolean coreFindsAFix = vulnerability.fixedVersionFor(component) != null;
        boolean keysEqual = osvKey.isPresent() && osvKey.equals(PackageKey.of(component));

        assertThat(coreFindsAFix).isEqualTo(expected);
        assertThat(keysEqual).isEqualTo(expected);
    }

    /**
     * The two places where the ledger is stricter than the core's search for a fix: a name that differs only in case,
     * and an ecosystem the table lacks. The core finds a fix for both; the ledger keys them apart.
     */
    @ParameterizedTest
    @CsvSource({
            "npm,       Lodash",
            "Debian:12, lodash"
    })
    void theLedgerIsStricterThanTheCoreForCaseAndUnknownEcosystems(String ecosystem, String name) {
        Purl component = Purl.parse("pkg:npm/lodash@4.17.20");
        OsvVulnerability vulnerability = new OsvVulnerability("GHSA-test", List.of(), null, List.of(),
                List.of(new OsvAffected(ecosystem, name, null, List.of("999.0.0"))));

        assertThat(vulnerability.fixedVersionFor(component)).isEqualTo("999.0.0");
        assertThat(PackageKey.ofOsv(ecosystem, name, null)).isNotEqualTo(PackageKey.of(component));
    }
}
