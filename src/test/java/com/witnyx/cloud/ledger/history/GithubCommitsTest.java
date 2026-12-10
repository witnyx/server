package com.witnyx.cloud.ledger.history;

import com.witnyx.cloud.ledger.BatchRecorder;
import com.witnyx.cloud.ledger.history.GithubCommits.Commit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Reading GitHub's commits pages, and the URLs and headers both importers send (ruling 23). */
class GithubCommitsTest {

    private static final String SHA_A = "a".repeat(40);
    private static final String SHA_B = "b".repeat(40);
    private static final String SHA_C = "c".repeat(40);

    /** The real last page of {@code cisagov/kev-data}'s catalog history on 16 Nov 2026, newest first. */
    @Test
    void theRealLastKevPageEndsWithTheRepositorysFirstCommit() {
        List<Commit> commits = GithubCommits.readPage(LoopbackGithub.resource(
                "/ledger/history/commits-kev-data-page4.json")).orElseThrow();

        assertThat(commits).hasSize(44);
        assertThat(commits.getFirst()).isEqualTo(
                new Commit("bd36e533a4176137da15192917bb7de7b3d51ef9", "2025-04-17T17:47:41Z"));
        assertThat(commits.getLast()).isEqualTo(
                new Commit("2dd57cfafb7bfc237b22d9cb0749fe44923d8c3f", "2025-01-27T22:38:50Z"));
    }

    /** The real list of GHSA-jfh8-c2jp-5v3q's advisory file on 16 Nov 2026: one page of 25 commits. */
    @Test
    void theRealAdvisoryListIsOnePageOf25() {
        List<Commit> commits = GithubCommits.readPage(LoopbackGithub.resource(
                "/ledger/history/commits-GHSA-jfh8-c2jp-5v3q.json")).orElseThrow();

        assertThat(commits).hasSize(25);
        assertThat(commits.getLast()).isEqualTo(
                new Commit("a251e54891749aeb6ae0e46f83d2626779a76748", "2022-02-15T07:07:48Z"));
    }

    @Test
    void anEmptyPageReadsAsNoCommits() {
        assertThat(GithubCommits.readPage(bytes("[]"))).contains(List.of());
    }

    /**
     * One bad element makes the whole page unusable, so a listing never skips a commit silently. The pages are
     * written with single quotes, read as double quotes.
     */
    @ParameterizedTest
    @ValueSource(strings = {
            "not json",
            "{}",
            "[7]",
            "[{'sha':'a0000000000000000000000000000000000000aa',"
                    + "'commit':{'committer':{'date':'2025-01-27T22:38:50Z'}}},"
                    + "{'sha':'2dd57cf','commit':{'committer':{'date':'2025-01-27T22:38:50Z'}}}]",
            "[{'sha':'A0000000000000000000000000000000000000AA',"
                    + "'commit':{'committer':{'date':'2025-01-27T22:38:50Z'}}}]",
            "[{'commit':{'committer':{'date':'2025-01-27T22:38:50Z'}}}]",
            "[{'sha':'a0000000000000000000000000000000000000aa'}]",
            "[{'sha':'a0000000000000000000000000000000000000aa','commit':{}}]",
            "[{'sha':'a0000000000000000000000000000000000000aa','commit':{'committer':null}}]",
            "[{'sha':'a0000000000000000000000000000000000000aa','commit':{'committer':{'date':'yesterday'}}}]",
            "[{'sha':'a0000000000000000000000000000000000000aa',"
                    + "'commit':{'committer':{'date':'2025-13-40T22:38:50Z'}}}]",
            "[{'sha':'a0000000000000000000000000000000000000aa','sha':'b0000000000000000000000000000000000000bb',"
                    + "'commit':{'committer':{'date':'2025-01-27T22:38:50Z'}}}]"})
    void aPageWithAnyCommitThatDoesNotReadIsNotUsable(String page) {
        assertThat(GithubCommits.readPage(bytes(page.replace('\'', '"')))).isEmpty();
    }

    @Test
    void theCommitsUrlNamesThePathTheStartAndThePage() {
        URI url = GithubCommits.commitsUrl(URI.create("https://api.github.com"), "cisagov/kev-data",
                "known_exploited_vulnerabilities.json", Instant.parse("2025-01-01T00:00:00Z"), 3);

        assertThat(url).hasToString("https://api.github.com/repos/cisagov/kev-data/commits"
                + "?path=known_exploited_vulnerabilities.json&since=2025-01-01T00%3A00%3A00Z&per_page=100&page=3");
    }

    @Test
    void withoutAStartTheWholeHistoryIsListed() {
        URI url = GithubCommits.commitsUrl(URI.create("https://api.github.com"), "github/advisory-database",
                "advisories/github-reviewed/2021/12/GHSA-jfh8-c2jp-5v3q/GHSA-jfh8-c2jp-5v3q.json", null, 1);

        assertThat(url).hasToString("https://api.github.com/repos/github/advisory-database/commits"
                + "?path=advisories%2Fgithub-reviewed%2F2021%2F12%2FGHSA-jfh8-c2jp-5v3q%2FGHSA-jfh8-c2jp-5v3q.json"
                + "&per_page=100&page=1");
    }

    @Test
    void theFileUrlIsTheRepositoryTheCommitAndThePath() {
        URI url = GithubCommits.fileUrl(URI.create("https://raw.githubusercontent.com"), "github/advisory-database",
                "a251e54891749aeb6ae0e46f83d2626779a76748",
                "advisories/github-reviewed/2021/12/GHSA-jfh8-c2jp-5v3q/GHSA-jfh8-c2jp-5v3q.json");

        assertThat(url).hasToString("https://raw.githubusercontent.com/github/advisory-database/"
                + "a251e54891749aeb6ae0e46f83d2626779a76748/"
                + "advisories/github-reviewed/2021/12/GHSA-jfh8-c2jp-5v3q/GHSA-jfh8-c2jp-5v3q.json");
    }

    @Test
    void aRepositoryOrCommitThatDoesNotMatchIsRefusedBeforeAnyUrl() {
        URI raw = URI.create("https://raw.githubusercontent.com");
        assertThatThrownBy(() -> GithubCommits.fileUrl(raw, "a/b/c", SHA_A, "x.json"))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("not a valid repository");
        assertThatThrownBy(() -> GithubCommits.fileUrl(raw, "a/b", "HEAD", "x.json"))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("not a valid commit");
        assertThatThrownBy(() -> GithubCommits.commitsUrl(URI.create("https://api.github.com"), "../x", "x.json",
                null, 1)).isInstanceOf(IllegalArgumentException.class).hasMessage("not a valid repository");
    }

    @Test
    void theTokenIsSentOnlyWhenSet() {
        assertThat(GithubCommits.apiHeaders("")).containsExactly(Map.entry("X-GitHub-Api-Version", "2022-11-28"));
        assertThat(GithubCommits.apiHeaders(null)).containsOnlyKeys("X-GitHub-Api-Version");
        assertThat(GithubCommits.apiHeaders("ghp_example")).containsExactly(
                Map.entry("X-GitHub-Api-Version", "2022-11-28"), Map.entry("Authorization", "Bearer ghp_example"));
    }

    @Test
    void theApiIsTriedOnceAndRawFilesThreeTimes() {
        assertThat(GithubCommits.apiOptions(100, Duration.ofSeconds(1))).isEqualTo(new BatchRecorder.BatchOptions(
                "application/vnd.github+json", 100, 1, Duration.ZERO, Duration.ofSeconds(1)));
        assertThat(GithubCommits.rawOptions(100, Duration.ofSeconds(1))).isEqualTo(new BatchRecorder.BatchOptions(
                "*/*", 100, 3, Duration.ofSeconds(10), Duration.ofSeconds(1)));
    }

    /** A stored listing counts only when every page up to a short one is there; it comes back oldest first. */
    @Test
    void aStoredListingIsCompleteOnlyUpToAShortPage() {
        byte[] full = LoopbackGithub.commitsJson(
                LoopbackGithub.commits(100, SHA_A, Instant.parse("2025-01-01T00:00:00Z")));
        byte[] last = LoopbackGithub.commitsJson(List.of(new LoopbackGithub.Commit(SHA_B, "2026-01-01T00:00:00Z")));

        Optional<List<Commit>> complete = GithubCommits.stored(page -> switch (page) {
            case 1 -> Optional.of(last);
            default -> Optional.empty();
        });
        Optional<List<Commit>> twoPages = GithubCommits.stored(page -> switch (page) {
            case 1 -> Optional.of(full);
            case 2 -> Optional.of(bytes("[]"));
            default -> Optional.empty();
        });
        Optional<List<Commit>> missingSecondPage = GithubCommits.stored(page -> page == 1
                ? Optional.of(full) : Optional.empty());
        Optional<List<Commit>> unreadable = GithubCommits.stored(page -> Optional.of(bytes("not json")));

        assertThat(complete).contains(List.of(new Commit(SHA_B, "2026-01-01T00:00:00Z")));
        assertThat(twoPages).hasValueSatisfying(commits -> {
            assertThat(commits).hasSize(100);
            assertThat(commits.getFirst().sha()).isEqualTo(SHA_A);
        });
        assertThat(missingSecondPage).isEmpty();
        assertThat(unreadable).isEmpty();
    }

    /** A commit pushed while paging shifts the pages, so the last commit of one page repeats on the next. */
    @Test
    void aCommitRepeatedAtAPageEdgeIsListedOnce() {
        List<LoopbackGithub.Commit> firstPage = new ArrayList<>(
                LoopbackGithub.commits(100, null, Instant.parse("2025-02-01T00:00:00Z")));
        LoopbackGithub.Commit edge = firstPage.getLast();
        byte[] second = LoopbackGithub.commitsJson(List.of(edge,
                new LoopbackGithub.Commit(SHA_C, "2025-01-01T00:00:00Z")));

        List<Commit> commits = GithubCommits.stored(page -> switch (page) {
            case 1 -> Optional.of(LoopbackGithub.commitsJson(firstPage));
            case 2 -> Optional.of(second);
            default -> Optional.empty();
        }).orElseThrow();

        assertThat(commits).hasSize(101);
        assertThat(commits.getFirst().sha()).isEqualTo(SHA_C);
        assertThat(commits.get(1).sha()).isEqualTo(edge.sha());
        assertThat(commits).extracting(Commit::sha).doesNotHaveDuplicates();
    }

    private static byte[] bytes(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }
}
