package com.witnyx.cloud.ledger.history;

import com.witnyx.cloud.feeds.FeedFetcher;
import com.witnyx.cloud.ledger.history.GithubProperties.GhsaHistory;
import com.witnyx.cloud.ledger.history.GithubProperties.KevHistory;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.bind.PropertySourcesPlaceholdersResolver;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.PropertySource;
import org.springframework.core.io.ClassPathResource;

import java.io.IOException;
import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** {@code witnyx.ledger.github}: GitHub's two bases, the token, the budget and both histories (ruling 23). */
class GithubPropertiesTest {

    private static final URI API = URI.create("https://api.github.com");
    private static final URI RAW = URI.create("https://raw.githubusercontent.com");
    private static final Instant SINCE = Instant.parse("2025-01-01T00:00:00Z");
    private static final Instant HISTORY_START = Instant.parse("2025-01-27T22:38:50Z");
    private static final String FIRST_COMMIT = "2dd57cfafb7bfc237b22d9cb0749fe44923d8c3f";
    private static final String KEV_PATH = "known_exploited_vulnerabilities.json";
    private static final KevHistory KEV =
            new KevHistory(true, "cisagov/kev-data", KEV_PATH, SINCE, HISTORY_START, FIRST_COMMIT, 33_554_432L);
    private static final GhsaHistory GHSA = new GhsaHistory(true, "github/advisory-database", 200, 4_194_304L);
    private static final String TOKEN = "ghp_SECRET0123456789";

    @Test
    void theProductionDefaultsBind() throws IOException {
        assertThat(bind("application.yml")).isEqualTo(
                new GithubProperties(API, RAW, "", Duration.ofSeconds(1), 50, KEV, GHSA));
    }

    @Test
    void theTestProfileUsesAnUnreachableLoopbackBaseAndNoToken() throws IOException {
        URI loopback = URI.create("http://127.0.0.1:1");
        assertThat(bind("application-test.yml", "application.yml")).isEqualTo(
                new GithubProperties(loopback, loopback, "", Duration.ZERO, 1000, KEV, GHSA));
    }

    @ParameterizedTest
    @ValueSource(strings = {"https://api.github.com", "https://api.github.com/", "https://ghe.example.eu/api/v3",
            "http://127.0.0.1:8080/api"})
    void anAbsoluteHttpOrHttpsBaseWithAHostIsAccepted(String base) {
        assertThat(properties(URI.create(base), URI.create(base), "").apiBase()).isEqualTo(URI.create(base));
    }

    @ParameterizedTest
    @ValueSource(strings = {"api.github.com", "/repos", "ftp://api.github.com", "file:///etc/passwd", "https:///x",
            "https://user@api.github.com", "https://api.github.com?x=1", "https://api.github.com#top"})
    void anyOtherBaseIsRefused(String base) {
        assertThatThrownBy(() -> properties(URI.create(base), RAW, ""))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.ledger.github.api-base must be an absolute http or https URL with a host, "
                        + "without user info, query or fragment");
        assertThatThrownBy(() -> properties(API, URI.create(base), ""))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.ledger.github.raw-base must be an absolute http or https URL with a host, "
                        + "without user info, query or fragment");
    }

    @Test
    void aMissingTokenIsEmptyAndAnyTokenIsHiddenFromToString() {
        GithubProperties none = properties(API, RAW, null);
        GithubProperties some = properties(API, RAW, TOKEN);

        assertThat(none.token()).isEmpty();
        assertThat(none.hasToken()).isFalse();
        assertThat(some.hasToken()).isTrue();
        assertThat(some.toString()).contains("token=(set)").contains("maxRequests=50")
                .doesNotContain(TOKEN);
        assertThat(none.toString()).contains("token=(empty)");
    }

    /** A token that could not go into a header is refused at start-up, and the message does not quote it. */
    @ParameterizedTest
    @ValueSource(strings = {"two words", "tab\there", "caf" + (char) 0xE9})
    void aTokenOutsideVisibleAsciiIsRefused(String token) {
        assertThatThrownBy(() -> properties(API, RAW, token))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.ledger.github.token must be empty or 1 to 1024 visible ASCII characters "
                        + "without spaces");
    }

    @Test
    void aTokenIsAtMost1024Characters() {
        assertThat(properties(API, RAW, "t".repeat(1024)).hasToken()).isTrue();
        assertThatThrownBy(() -> properties(API, RAW, "t".repeat(1025)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageStartingWith("witnyx.ledger.github.token must be");
    }

    @Test
    void theIntervalAndTheBudget() {
        assertThat(new GithubProperties(API, RAW, "", Duration.ZERO, 1, KEV, GHSA).maxRequests()).isEqualTo(1);
        assertThatThrownBy(() -> new GithubProperties(API, RAW, "", Duration.ofSeconds(-1), 50, KEV, GHSA))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.ledger.github.interval must be zero or more");
        assertThatThrownBy(() -> new GithubProperties(API, RAW, "", null, 50, KEV, GHSA))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.ledger.github.interval must be zero or more");
        assertThatThrownBy(() -> new GithubProperties(API, RAW, "", Duration.ZERO, 0, KEV, GHSA))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.ledger.github.max-requests must be at least 1");
    }

    @Test
    void bothHistoriesMustBeSet() {
        assertThatThrownBy(() -> new GithubProperties(API, RAW, "", Duration.ZERO, 50, null, GHSA))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.ledger.github.kev-history must be set");
        assertThatThrownBy(() -> new GithubProperties(API, RAW, "", Duration.ZERO, 50, KEV, null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.ledger.github.ghsa-history must be set");
    }

    @ParameterizedTest
    @ValueSource(strings = {"cisagov", "cisagov/kev-data/main", "../kev-data", "cisa gov/kev-data", "/kev-data",
            "cisagov/"})
    void aRepositoryMustBeOwnerSlashName(String repository) {
        assertThatThrownBy(() -> new KevHistory(true, repository, KEV_PATH, SINCE, HISTORY_START, FIRST_COMMIT, 1))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.ledger.github.kev-history.repository must be owner/name");
        assertThatThrownBy(() -> new GhsaHistory(true, repository, 200, 1))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.ledger.github.ghsa-history.repository must be owner/name");
    }

    @ParameterizedTest
    @ValueSource(strings = {"known_exploited_vulnerabilities.json", "data/kev.json", "a/b/c/d/e/f/g/h/i/j.json",
            "KEV-2025.v1.json"})
    void aPlainRelativeFilePathIsAccepted(String path) {
        assertThat(new KevHistory(true, "cisagov/kev-data", path, SINCE, HISTORY_START, FIRST_COMMIT, 1).path())
                .isEqualTo(path);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "/known.json", "known.json/", "data//kev.json", "../kev.json", "data/../kev.json",
            "./kev.json", ".hidden.json", "kev data.json", "kev.json?ref=main", "kev.json#x", "data\\kev.json",
            "a/b/c/d/e/f/g/h/i/j/k.json"})
    void anyOtherPathIsRefused(String path) {
        assertThatThrownBy(() -> new KevHistory(true, "cisagov/kev-data", path, SINCE, HISTORY_START, FIRST_COMMIT,
                1)).isInstanceOf(IllegalArgumentException.class)
                .hasMessageStartingWith("witnyx.ledger.github.kev-history.path must be a relative file path");
    }

    @Test
    void aPathIsAtMost200Characters() {
        String longest = "a".repeat(195) + ".json";
        assertThat(new KevHistory(true, "cisagov/kev-data", longest, SINCE, HISTORY_START, FIRST_COMMIT, 1).path())
                .hasSize(200);
        assertThatThrownBy(() -> new KevHistory(true, "cisagov/kev-data", "a" + longest, SINCE, HISTORY_START,
                FIRST_COMMIT, 1)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void theListingMustStartNoLaterThanTheFirstVersion() {
        assertThat(new KevHistory(true, "cisagov/kev-data", KEV_PATH, HISTORY_START, HISTORY_START, FIRST_COMMIT, 1)
                .since()).isEqualTo(HISTORY_START);
        assertThatThrownBy(() -> new KevHistory(true, "cisagov/kev-data", KEV_PATH, HISTORY_START.plusSeconds(1),
                HISTORY_START, FIRST_COMMIT, 1)).isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.ledger.github.kev-history.since must not be after history-start");
        assertThatThrownBy(() -> new KevHistory(true, "cisagov/kev-data", KEV_PATH, null, HISTORY_START,
                FIRST_COMMIT, 1)).isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.ledger.github.kev-history.since and history-start must be set");
        assertThatThrownBy(() -> new KevHistory(true, "cisagov/kev-data", KEV_PATH, SINCE, null, FIRST_COMMIT, 1))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.ledger.github.kev-history.since and history-start must be set");
    }

    @ParameterizedTest
    @ValueSource(strings = {"2dd57cf", "2DD57CFAFB7BFC237B22D9CB0749FE44923D8C3F",
            "2dd57cfafb7bfc237b22d9cb0749fe44923d8c3f0", "main"})
    void theFirstCommitIsAFullLowercaseCommitId(String commit) {
        assertThatThrownBy(() -> new KevHistory(true, "cisagov/kev-data", KEV_PATH, SINCE, HISTORY_START, commit, 1))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.ledger.github.kev-history.first-commit must be a full lowercase commit ID");
    }

    @Test
    void maxBytesIsWithinTheFetchersCap() {
        assertThat(new KevHistory(true, "cisagov/kev-data", KEV_PATH, SINCE, HISTORY_START, FIRST_COMMIT,
                FeedFetcher.MAX_CAP).maxBytes()).isEqualTo(FeedFetcher.MAX_CAP);
        assertThat(new GhsaHistory(true, "github/advisory-database", 1, 1).maxBytes()).isEqualTo(1);
        for (long maxBytes : new long[] {0, -1, FeedFetcher.MAX_CAP + 1}) {
            assertThatThrownBy(() -> new KevHistory(true, "cisagov/kev-data", KEV_PATH, SINCE, HISTORY_START,
                    FIRST_COMMIT, maxBytes)).isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("witnyx.ledger.github.kev-history.max-bytes must be 1 to " + FeedFetcher.MAX_CAP);
            assertThatThrownBy(() -> new GhsaHistory(true, "github/advisory-database", 200, maxBytes))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("witnyx.ledger.github.ghsa-history.max-bytes must be 1 to "
                            + FeedFetcher.MAX_CAP);
        }
    }

    @Test
    void atLeastOneAdvisoryPerRun() {
        assertThatThrownBy(() -> new GhsaHistory(true, "github/advisory-database", 0, 1))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.ledger.github.ghsa-history.max-advisories must be at least 1");
    }

    /** A bad token stops the start-up, and no message in the failure quotes it. */
    @Test
    void anInvalidTokenStopsTheApplicationFromStartingWithoutQuotingIt() {
        String badToken = "SECRET token";
        new ApplicationContextRunner()
                .withUserConfiguration(BindGithubProperties.class)
                .withPropertyValues(
                        "witnyx.ledger.github.api-base=https://api.github.com",
                        "witnyx.ledger.github.raw-base=https://raw.githubusercontent.com",
                        "witnyx.ledger.github.token=" + badToken,
                        "witnyx.ledger.github.interval=PT1S",
                        "witnyx.ledger.github.max-requests=50",
                        "witnyx.ledger.github.kev-history.enabled=true",
                        "witnyx.ledger.github.kev-history.repository=cisagov/kev-data",
                        "witnyx.ledger.github.kev-history.path=" + KEV_PATH,
                        "witnyx.ledger.github.kev-history.since=2025-01-01T00:00:00Z",
                        "witnyx.ledger.github.kev-history.history-start=2025-01-27T22:38:50Z",
                        "witnyx.ledger.github.kev-history.first-commit=" + FIRST_COMMIT,
                        "witnyx.ledger.github.kev-history.max-bytes=33554432",
                        "witnyx.ledger.github.ghsa-history.enabled=true",
                        "witnyx.ledger.github.ghsa-history.repository=github/advisory-database",
                        "witnyx.ledger.github.ghsa-history.max-advisories=200",
                        "witnyx.ledger.github.ghsa-history.max-bytes=4194304")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).rootCause()
                            .isInstanceOf(IllegalArgumentException.class)
                            .hasMessageStartingWith("witnyx.ledger.github.token must be");
                    for (Throwable cause = context.getStartupFailure(); cause != null; cause = cause.getCause()) {
                        assertThat(String.valueOf(cause.getMessage())).doesNotContain("SECRET");
                    }
                });
    }

    @Configuration(proxyBeanMethods = false)
    @EnableConfigurationProperties(GithubProperties.class)
    static class BindGithubProperties {
    }

    private static GithubProperties properties(URI api, URI raw, String token) {
        return new GithubProperties(api, raw, token, Duration.ofSeconds(1), 50, KEV, GHSA);
    }

    /**
     * Binds {@code witnyx.ledger.github} from the given YAML files, the first file winning as a profile's does.
     * Placeholders resolve against these files only, so {@code ${WITNYX_GITHUB_TOKEN:}} is its default here
     * whatever the environment holds.
     */
    private static GithubProperties bind(String... files) throws IOException {
        List<PropertySource<?>> sources = new ArrayList<>();
        for (String file : files) {
            sources.addAll(new YamlPropertySourceLoader().load(file, new ClassPathResource(file)));
        }
        return new Binder(ConfigurationPropertySources.from(sources), new PropertySourcesPlaceholdersResolver(sources))
                .bind("witnyx.ledger.github", GithubProperties.class)
                .get();
    }
}
