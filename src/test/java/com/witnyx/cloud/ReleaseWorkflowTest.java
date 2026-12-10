package com.witnyx.cloud;

import org.junit.jupiter.api.Test;
import org.yaml.snakeyaml.Yaml;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.IntStream;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Guards .github/workflows/release.yml (plan M9d, Decisions 1, 3 and 4): every action pinned by its full commit SHA
 * with its version beside it, no cache in any job, a read-only token except in the three jobs that need more, the
 * image built, compared with the build job's jar and smoke-tested three ways on both architectures before anything is
 * pushed, every push, signature, attestation and draft release only in a publishing run (which scripts/release-plan.sh
 * allows only in witnyx/server, through the plan job every other job needs), both SBOMs named with the release's
 * version, and the server's names throughout. It reads the workflow with SnakeYAML, as {@code DeploymentFilesTest}
 * reads compose; the version comments, which YAML drops, are read from the text.
 */
class ReleaseWorkflowTest {

    private static final String WORKFLOW = ".github/workflows/release.yml";
    private static final Pattern USES_LINE = Pattern.compile("(?m)^\\s*-?\\s*uses:\\s+(.*)$");
    /** {@code owner/repo@<40 hex> # vX...}, with an optional path after the repository. */
    private static final Pattern PINNED = Pattern.compile("[\\w.-]+/[\\w.-]+(/[\\w./-]+)?@[0-9a-f]{40} # v\\d\\S*");
    private static final String PUBLISHING_JOB = "needs.plan.outputs.publish == 'true'";
    private static final String PUBLISHING_STEP = "env.PUBLISH == 'true'";
    private static final String IMAGE = "ghcr.io/witnyx/server";
    private static final String IDENTITY = "https://github.com/witnyx/server/.github/workflows/release.yml@refs/tags/v";
    /** The tool that checks both SBOMs: witnyx 0.5.0, by its index digest (plan M9d, ruling T5-1). */
    private static final String CHECK_IMAGE =
            "ghcr.io/witnyx/witnyx@sha256:51d3fd225bc4c6ddc4d43e31ff3c07425acae55a02571108a5c0a22daffda851";

    private static String text() throws IOException {
        return Files.readString(Path.of(WORKFLOW), StandardCharsets.UTF_8);
    }

    private static Map<String, Object> workflow() throws IOException {
        return new Yaml().load(text());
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

    private static String uses(Map<String, Object> step) {
        return String.valueOf(step.getOrDefault("uses", ""));
    }

    /** Whether a step logs in to the registry, pushes an image, signs, attests or creates or changes the release. */
    private static boolean publishes(Map<String, Object> step) {
        String run = run(step);
        return Stream.of("docker login", "docker push", "push=true", "--push", "imagetools create", "cosign sign",
                        "cosign attest", "gh release create", "gh release upload", "gh release edit")
                .anyMatch(run::contains)
                || uses(step).startsWith("actions/attest-build-provenance@")
                || uses(step).startsWith("docker/login-action@");
    }

    /** The jobs {@code job} needs: its {@code needs}, a name or a list of names. */
    private static List<String> needs(Map<String, Object> job) {
        Object needs = job.get("needs");
        if (needs instanceof List<?> list) {
            return list.stream().map(String::valueOf).toList();
        }
        return needs == null ? List.of() : List.of(String.valueOf(needs));
    }

    /** The index of the first step of {@code job} whose run holds {@code text}, or -1. */
    private static int stepRunning(Map<String, Object> job, String text) {
        List<Map<String, Object>> steps = steps(job);
        for (int i = 0; i < steps.size(); i++) {
            if (run(steps.get(i)).contains(text)) {
                return i;
            }
        }
        return -1;
    }

    /** Every key of {@code value} and of the maps and lists inside it, at any depth. */
    private static List<String> keys(Object value) {
        List<String> keys = new ArrayList<>();
        if (value instanceof Map<?, ?> map) {
            map.forEach((key, inner) -> {
                keys.add(String.valueOf(key));
                keys.addAll(keys(inner));
            });
        } else if (value instanceof List<?> list) {
            list.forEach(item -> keys.addAll(keys(item)));
        }
        return keys;
    }

    @Test
    void everyActionIsPinnedByFullShaAndNoJobCaches() throws IOException {
        String text = text();
        List<String> lines = USES_LINE.matcher(text).results().map(line -> line.group(1).strip()).toList();
        assertThat(lines).isNotEmpty().allSatisfy(line -> assertThat(line).matches(PINNED));
        long parsed = jobs().values().stream().flatMap(job -> steps(job).stream())
                .filter(step -> step.containsKey("uses")).count();
        assertThat(lines).as("every uses: line is a step's").hasSize((int) parsed);

        assertThat(lines).noneMatch(line -> line.startsWith("actions/cache"));
        assertThat(keys(workflow())).doesNotContain("cache");
        // setup-node caches npm by itself when a package.json names npm; the release says no outright.
        List<Map<String, Object>> setupNode = jobs().values().stream().flatMap(job -> steps(job).stream())
                .filter(step -> uses(step).startsWith("actions/setup-node@")).toList();
        assertThat(setupNode).isNotEmpty()
                .allSatisfy(step -> assertThat(map(step.get("with"))).containsEntry("package-manager-cache", false));
    }

    @Test
    void theTokenIsReadOnlyExceptWhereAJobNeedsMore() throws IOException {
        assertThat(workflow().get("permissions")).isEqualTo(Map.of("contents", "read"));

        Map<String, Object> granted = new LinkedHashMap<>();
        jobs().forEach((name, job) -> {
            if (job.containsKey("permissions")) {
                granted.put(name, job.get("permissions"));
            }
        });
        assertThat(granted).containsOnlyKeys("image", "publish", "image-manifest");
        assertThat(granted.get("image")).isEqualTo(Map.of("contents", "read", "packages", "write"));
        assertThat(granted.get("publish"))
                .isEqualTo(Map.of("contents", "write", "id-token", "write", "attestations", "write"));
        assertThat(granted.get("image-manifest")).isEqualTo(
                Map.of("contents", "read", "packages", "write", "id-token", "write", "attestations", "write"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void theImageIsBuiltAndSmokeTestedOnBothArchitectures() throws IOException {
        Map<String, Object> image = jobs().get("image");
        assertThat(image.get("runs-on")).isEqualTo("${{ matrix.runner }}");
        List<Map<String, Object>> include =
                (List<Map<String, Object>>) map(map(image.get("strategy")).get("matrix")).get("include");
        assertThat(include).extracting(row -> row.get("runner") + " " + row.get("platform"))
                .containsExactly("ubuntu-24.04 linux/amd64", "ubuntu-24.04-arm linux/arm64");
        assertThat(map(image.get("env"))).containsEntry("PLATFORM", "${{ matrix.platform }}");

        int build = stepRunning(image, "--load -t witnyx-server:smoke .");
        int required = stepRunning(image, "bash deploy/smoke-test.sh required");
        int example = stepRunning(image, "bash deploy/smoke-test.sh example");
        int demo = stepRunning(image, "bash deploy/smoke-test.sh demo");
        assertThat(build).as("the build for this platform").isNotNegative();
        assertThat(run(steps(image).get(build))).contains("--platform \"$PLATFORM\"");
        assertThat(List.of(required, example, demo)).allSatisfy(smoke -> assertThat(smoke).isGreaterThan(build));
        assertThat(map(steps(image).get(required).get("env")))
                .containsEntry("WITNYX_IMAGE", "witnyx-server").containsEntry("APP_VERSION", "smoke");

        List<Map<String, Object>> steps = steps(image);
        int firstPush = IntStream.range(0, steps.size()).filter(i -> publishes(steps.get(i))).findFirst().orElse(-1);
        assertThat(firstPush).as("the push by digest").isNotNegative();
        assertThat(List.of(required, example, demo)).allSatisfy(smoke -> assertThat(smoke).isLessThan(firstPush));
    }

    /**
     * Before the smoke tests, the image job compares the image's jar, LICENSE and NOTICE byte for byte with the build
     * job's, which it put where the Dockerfile reads them; after the push, the pushed image's jar again.
     */
    @Test
    void theImageHoldsTheBuildJobsJarLicenseAndNotice() throws IOException {
        Map<String, Object> image = jobs().get("image");
        List<Map<String, Object>> steps = steps(image);
        int put = stepRunning(image, "cp server-build/target/witnyx-cloud.jar target/witnyx-cloud.jar");
        int build = stepRunning(image, "--load -t witnyx-server:smoke .");
        int compare = stepRunning(image, "cmp image-jar server-build/target/witnyx-cloud.jar");
        int required = stepRunning(image, "bash deploy/smoke-test.sh required");
        assertThat(put).as("the copy of the build job's jar").isNotNegative().isLessThan(build);
        assertThat(run(steps.get(put))).contains("cp server-build/dist/NOTICE target/NOTICE");
        assertThat(compare).as("the comparison").isGreaterThan(build).isLessThan(required);

        Map<String, Object> step = steps.get(compare);
        assertThat(step).doesNotContainKey("if").doesNotContainKey("continue-on-error");
        assertThat(run(step)).doesNotContain("|| true");
        assertThat(run(step).lines().map(String::strip).toList()).contains(
                "id=$(docker create witnyx-server:smoke)",
                "docker cp \"$id:/usr/share/doc/witnyx-server\" image-doc",
                "docker cp \"$id:/app/witnyx-cloud.jar\" image-jar",
                "cmp image-doc/LICENSE server-build/dist/LICENSE",
                "cmp image-doc/NOTICE server-build/dist/NOTICE",
                "cmp image-jar server-build/target/witnyx-cloud.jar");

        int push = IntStream.range(0, steps.size()).filter(i -> publishes(steps.get(i))).findFirst().orElse(-1);
        assertThat(push).as("the push by digest").isGreaterThan(required);
        assertThat(run(steps.get(push)).lines().map(String::strip).toList())
                .contains("cmp pushed-jar server-build/target/witnyx-cloud.jar");
    }

    /**
     * The gate's wiring (Review Focus 4), which release-plan.test.sh and release-versions.test.sh cannot see: the plan
     * job's outputs are its plan step's, which writes what scripts/release-plan.sh prints from the run's own context;
     * a tag runs scripts/release-versions.sh in the same job; and every other job needs the plan and runs only on its
     * word.
     */
    @Test
    void thePlanJobsScriptsDecideAndEveryOtherJobWaitsForThem() throws IOException {
        Map<String, Map<String, Object>> jobs = jobs();
        Map<String, Object> plan = jobs.get("plan");
        assertThat(plan).doesNotContainKey("needs").doesNotContainKey("if").doesNotContainKey("continue-on-error");
        assertThat(map(plan.get("outputs"))).isEqualTo(Map.of(
                "version", "${{ steps.plan.outputs.version }}",
                "build", "${{ steps.plan.outputs.build }}",
                "publish", "${{ steps.plan.outputs.publish }}"));

        List<Map<String, Object>> steps = steps(plan);
        int decide = IntStream.range(0, steps.size()).filter(i -> "plan".equals(steps.get(i).get("id")))
                .findFirst().orElse(-1);
        assertThat(decide).as("the step with id plan").isNotNegative();
        Map<String, Object> decision = steps.get(decide);
        assertThat(decision).doesNotContainKey("if").doesNotContainKey("continue-on-error");
        assertThat(run(decision).lines().toList())
                .startsWith("bash scripts/release-plan.sh > plan.txt", "cat plan.txt >> \"$GITHUB_OUTPUT\"");
        assertThat(map(decision.get("env"))).isEqualTo(Map.of(
                "EVENT", "${{ github.event_name }}",
                "REF_TYPE", "${{ github.ref_type }}",
                "REF_NAME", "${{ github.ref_name }}",
                "DRY_RUN", "${{ inputs.dry-run }}",
                "RUN_NUMBER", "${{ github.run_number }}",
                "REPOSITORY", "${{ github.repository }}"));
        for (int i = 0; i < steps.size(); i++) {
            if (i != decide) {
                assertThat(run(steps.get(i))).as("only the plan step writes the outputs")
                        .doesNotContain("GITHUB_OUTPUT");
            }
        }

        int versions = stepRunning(plan, "bash scripts/release-versions.sh");
        assertThat(versions).as("the check of the files' version").isGreaterThan(decide);
        Map<String, Object> check = steps.get(versions);
        assertThat(check.get("if")).isEqualTo("github.ref_type == 'tag'");
        assertThat(check).doesNotContainKey("continue-on-error");
        assertThat(run(check).strip()).isEqualTo("bash scripts/release-versions.sh \"${VERSION%%-*}\"");
        assertThat(map(check.get("env"))).isEqualTo(Map.of("VERSION", "${{ steps.plan.outputs.version }}"));

        jobs.forEach((name, job) -> {
            if (!"plan".equals(name)) {
                assertThat(needs(job)).as("%s needs", name).contains("plan");
                assertThat(job.get("if")).as("%s runs on the plan's word", name)
                        .isIn("needs.plan.outputs.build == 'true'", PUBLISHING_JOB);
                assertThat(job).as(name).doesNotContainKey("continue-on-error");
            }
        });
        assertThat(jobs.get("build").get("if")).isEqualTo("needs.plan.outputs.build == 'true'");
    }

    /**
     * Both SBOMs name the release's version and the tagged commit's time, so a rebuild of the same tag gives the same
     * files. pnpm writes the web app as 0.0.0 (web/package.json), with the run's time and a random serial number, so
     * its SBOM reaches dist/ only through jq, which sets the three, and both checks read the version.
     */
    @Test
    void bothSbomsNameTheReleasesVersionAndTheTaggedCommitsTime() throws IOException {
        Map<String, Object> build = jobs().get("build");
        int bundle = stepRunning(build, "pnpm --dir web sbom");
        assertThat(bundle).as("the bundle step").isNotNegative();
        String run = run(steps(build).get(bundle));

        int pnpm = run.indexOf(
                "pnpm --dir web sbom --sbom-format cyclonedx --prod > target/witnyx-server-web-sbom.cdx.json");
        int written = run.indexOf("target/witnyx-server-web-sbom.cdx.json > dist/witnyx-server-web-sbom.cdx.json");
        assertThat(pnpm).as("pnpm writes the web SBOM to target/").isNotNegative();
        assertThat(written).as("jq writes it to dist/").isGreaterThan(pnpm);
        assertThat(run).containsOnlyOnce("> dist/witnyx-server-web-sbom.cdx.json");
        assertThat(run.substring(pnpm, written)).contains("--arg v \"$VERSION\"")
                .contains("--arg created \"$BUILD_TIME\"")
                .contains(".metadata.component.version = $v")
                .contains(".metadata.timestamp = $created")
                .contains(".serialNumber = $serial")
                .contains("uuid.uuid5(uuid.NAMESPACE_URL, sys.argv[1])")
                .doesNotContain("uuid4");

        List<String> checks = run.lines().map(String::strip).filter(line -> line.startsWith("jq -e")).toList();
        assertThat(checks).hasSize(2).allSatisfy(line -> assertThat(line).contains("--arg v \"$VERSION\"")
                .contains(".metadata.component.version == $v"));
        assertThat(checks.get(0)).endsWith(" dist/witnyx-server-sbom.cdx.json");
        assertThat(checks.get(1)).endsWith(" dist/witnyx-server-web-sbom.cdx.json")
                .contains("--arg created \"$BUILD_TIME\"").contains(".metadata.timestamp == $created");
        assertThat(run.indexOf(checks.get(1))).isGreaterThan(written);
    }

    @Test
    void onlyAPublishingRunPushesSignsOrDrafts() throws IOException {
        Map<String, Integer> publishing = new LinkedHashMap<>();
        jobs().forEach((name, job) -> {
            boolean gatedJob = PUBLISHING_JOB.equals(job.get("if"))
                    && String.valueOf(job.get("needs")).contains("plan");
            boolean stepsMayGate = "${{ needs.plan.outputs.publish }}".equals(map(job.get("env")).get("PUBLISH"));
            for (Map<String, Object> step : steps(job)) {
                if (publishes(step)) {
                    boolean gatedStep = stepsMayGate && PUBLISHING_STEP.equals(step.get("if"));
                    assertThat(gatedJob || gatedStep).as("%s: %s", name, step.get("name")).isTrue();
                    publishing.merge(name, 1, Integer::sum);
                }
            }
        });
        assertThat(publishing).containsExactly(Map.entry("image", 1), Map.entry("publish", 3),
                Map.entry("image-manifest", 3));
        // The image is pushed by digest after its own smoke tests; it is tagged, signed and released only after both.
        assertThat(String.valueOf(jobs().get("publish").get("needs"))).contains("image").contains("bundle");
        assertThat(String.valueOf(jobs().get("image-manifest").get("needs"))).contains("image").contains("publish");
    }

    @Test
    void theNamesAreTheServers() throws IOException {
        String text = text();
        Map<String, Map<String, Object>> jobs = jobs();
        assertThat(map(jobs.get("image").get("env"))).containsEntry("IMAGE", IMAGE);
        assertThat(map(jobs.get("image-manifest").get("env"))).containsEntry("IMAGE", IMAGE);
        assertThat(steps(jobs.get("image-manifest")))
                .filteredOn(step -> uses(step).startsWith("actions/attest-build-provenance@"))
                .singleElement()
                .satisfies(step -> assertThat(map(step.get("with"))).containsEntry("subject-name", IMAGE)
                        .containsEntry("push-to-registry", true));

        Matcher identity = Pattern.compile("--certificate-identity\\s+\"?([^\"\\s]+)").matcher(text);
        List<String> identities = identity.results().map(result -> result.group(1)).toList();
        assertThat(identities).hasSizeGreaterThanOrEqualTo(4).allSatisfy(name -> assertThat(name).startsWith(IDENTITY));
        assertThat(text).doesNotContain("github.com/witnyx/witnyx")
                .contains("gh attestation verify oci://ghcr.io/witnyx/server:$VERSION --repo witnyx/server")
                .contains("--title \"Witnyx server $VERSION\"");
        assertThat(text.replace(CHECK_IMAGE, "")).doesNotContain("ghcr.io/witnyx/witnyx");
        assertThat(text).contains(CHECK_IMAGE);

        assertThat(steps(jobs.get("plan")))
                .filteredOn(step -> "plan".equals(step.get("id")))
                .singleElement()
                .satisfies(step -> assertThat(map(step.get("env")))
                        .containsEntry("REPOSITORY", "${{ github.repository }}"));
    }
}
