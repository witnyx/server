package com.witnyx.cloud;

import org.junit.jupiter.api.Test;
import org.yaml.snakeyaml.Yaml;

import java.io.IOException;
import java.util.List;
import java.util.Map;

import static com.witnyx.cloud.DocumentChecks.read;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * Guards .github/workflows/ci.yml's {@code scripts} and {@code smoke} jobs, on which "CI on every pull request" rests
 * (plan M9d, Review Focus 1): the workflow runs on every pull request; every checkout keeps no credentials; the scripts
 * job runs ShellCheck and each script's own test; and the smoke job builds the web app, the jar, its NOTICE and the
 * image, in that order, then runs deploy/smoke-test.sh's three modes against that image. It reads the workflow with
 * SnakeYAML, as {@code ReleaseWorkflowTest} reads release.yml; {@code DeploymentFilesTest} pins the build job and the
 * action pins.
 */
class CiWorkflowTest {

    private static final String WORKFLOW = ".github/workflows/ci.yml";

    private static Map<String, Object> workflow() throws IOException {
        return new Yaml().load(read(WORKFLOW));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Map<String, Object>> jobs() throws IOException {
        return (Map<String, Map<String, Object>>) workflow().get("jobs");
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> steps(Map<String, Object> job) {
        return (List<Map<String, Object>>) job.get("steps");
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object value) {
        return value == null ? Map.of() : (Map<String, Object>) value;
    }

    private static String run(Map<String, Object> step) {
        return String.valueOf(step.getOrDefault("run", ""));
    }

    /** The index of the first step of {@code job} that has the line {@code line} in its run, or -1. */
    private static int stepWithLine(Map<String, Object> job, String line) {
        List<Map<String, Object>> steps = steps(job);
        for (int i = 0; i < steps.size(); i++) {
            if (run(steps.get(i)).lines().map(String::strip).anyMatch(line::equals)) {
                return i;
            }
        }
        return -1;
    }

    /** YAML 1.1, which SnakeYAML reads, takes the key {@code on} for the boolean true. */
    @Test
    void itRunsOnEveryPullRequestAndEveryCheckoutKeepsNoCredentials() throws IOException {
        Map<?, ?> parsed = workflow();
        Object on = parsed.containsKey("on") ? parsed.get("on") : parsed.get(Boolean.TRUE);
        Map<String, Object> triggers = map(on);
        assertThat(triggers).containsKey("pull_request");
        assertThat(map(triggers.get("pull_request"))).as("no filter on pull requests").isEmpty();

        Map<String, Map<String, Object>> jobs = jobs();
        assertThat(jobs).containsKeys("build", "scripts", "smoke");
        jobs.forEach((name, job) -> {
            assertThat(job).as(name).doesNotContainKey("if").doesNotContainKey("continue-on-error");
            List<Map<String, Object>> checkouts = steps(job).stream()
                    .filter(step -> String.valueOf(step.get("uses")).startsWith("actions/checkout@")).toList();
            assertThat(checkouts).as("%s's checkout", name).hasSize(1).allSatisfy(step ->
                    assertThat(map(step.get("with"))).containsEntry("persist-credentials", false));
            assertThat(steps(job)).as("%s's steps", name).allSatisfy(step ->
                    assertThat(step).doesNotContainKey("if").doesNotContainKey("continue-on-error"));
        });
    }

    @Test
    void theScriptsJobRunsShellCheckAndEachScriptsOwnTest() throws IOException {
        Map<String, Object> scripts = jobs().get("scripts");
        assertThat(scripts).as("the scripts job").isNotNull();
        int shellcheck = stepWithLine(scripts, "shellcheck scripts/*.sh deploy/smoke-test.sh deploy/build-image.sh");
        int tests = stepWithLine(scripts, "for t in scripts/*.test.sh; do bash \"$t\"; done");
        assertThat(shellcheck).as("the ShellCheck step").isNotNegative();
        assertThat(tests).as("the scripts' tests").isGreaterThan(shellcheck);
    }

    /**
     * The smoke job builds the image from this commit's jar, which holds the web app, and its NOTICE, then runs the
     * three modes against it: the five required settings, the example settings copied unchanged, and the demo.
     */
    @Test
    void theSmokeJobBuildsThisCommitsImageAndRunsTheThreeModes() throws IOException {
        Map<String, Object> smoke = jobs().get("smoke");
        assertThat(smoke).as("the smoke job").isNotNull();
        assertThat(smoke.get("timeout-minutes")).isEqualTo(30);
        assertThat(smoke.get("runs-on")).isEqualTo("ubuntu-24.04");

        List<String> order = List.of(
                "pnpm --dir web install --frozen-lockfile",
                "pnpm --dir web run build",
                "mvn -B -ntp -q package -DskipTests",
                "bash scripts/notice.sh build target/witnyx-cloud.jar web/dist/.vite/license.md target/NOTICE",
                "docker build --build-arg VERSION=ci -t witnyx-server:ci .",
                "bash deploy/smoke-test.sh required",
                "bash deploy/smoke-test.sh example",
                "bash deploy/smoke-test.sh demo");
        List<String> lines = steps(smoke).stream().flatMap(step -> run(step).lines().map(String::strip)).toList();
        assertThat(lines).containsSubsequence(order);
        assertThat(order).allSatisfy(line -> assertThat(lines).containsOnlyOnce(line));

        int modes = stepWithLine(smoke, "bash deploy/smoke-test.sh required");
        assertThat(map(steps(smoke).get(modes).get("env")))
                .isEqualTo(Map.of("WITNYX_IMAGE", "witnyx-server", "APP_VERSION", "ci"));
    }
}
