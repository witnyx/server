package com.witnyx.cloud;

import com.fasterxml.jackson.databind.cfg.PackageVersion;
import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.core.sbom.Component;
import com.witnyx.core.sbom.Sbom;
import com.witnyx.core.sbom.SbomFormat;
import com.witnyx.core.sbom.SbomLoader;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.lang.management.ManagementFactory;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Pins the build: the core library reads an SBOM on the cloud's classpath, Jackson 2 runs at the version the core
 * is built and tested with (ruling 2) and without its YAML module, and Surefire starts the JVM with Mockito's agent
 * (ruling 32).
 */
class CoreLibraryTest {

    /** SHA-256 of {@code src/test/resources/sbom/cyclonedx-small.json}. A changed fixture fails here first. */
    static final String SMALL_SBOM_SHA256 = "25f0f653d9c9fb7a2e40b51c25915a17e4ce868168ed7137f0506555de042cce";

    @Test
    void theCoreReadsTheSmallCycloneDxFixture() throws IOException {
        byte[] bytes = resource("/sbom/cyclonedx-small.json");

        Sbom sbom = new SbomLoader().load(bytes, "upload");

        assertThat(sbom.format()).isEqualTo(SbomFormat.CYCLONEDX);
        assertThat(sbom.specVersion()).isEqualTo("1.6");
        assertThat(sbom.productName()).isEqualTo("shop-api");
        assertThat(sbom.components()).hasSize(3);
        assertThat(sbom.components()).filteredOn(Component::hasVersionedPurl)
                .extracting(component -> component.purl().canonical())
                .containsExactly("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "pkg:npm/lodash@4.17.20");
        Component withoutPurl = sbom.components().get(2);
        assertThat(withoutPurl.purl()).isNull();
        assertThat(withoutPurl.name()).isEqualTo("billing-rules");
        assertThat(withoutPurl.version()).isEqualTo("3.2.0");
        assertThat(sbom.sha256()).isEqualTo(Sha256.hex(bytes)).isEqualTo(SMALL_SBOM_SHA256);
    }

    /** The released jar the pom names, from Maven Central or the Witnyx Maven repository (DeploymentFilesTest). */
    @Test
    void theCoreIsTheReleaseThePomNames() {
        assertThat(Sbom.class.getProtectionDomain().getCodeSource().getLocation().getPath())
                .endsWith("/com/witnyx/witnyx-core/0.6.1/witnyx-core-0.6.1.jar");
    }

    /** Spring Boot 4.1.2 manages Jackson 2 at 2.21.7; the pom overrides it to the core's 2.23.0. */
    @Test
    void jackson2RunsAtTheCoresVersion() {
        assertThat(PackageVersion.VERSION.toString()).isEqualTo("2.23.0");
    }

    /** The pom excludes Jackson 2's YAML module, so Spring MVC cannot register a Jackson 2 YAML converter. */
    @Test
    void jackson2YamlIsNotOnTheClasspath() {
        assertThatThrownBy(() -> Class.forName("com.fasterxml.jackson.dataformat.yaml.YAMLFactory"))
                .isInstanceOf(ClassNotFoundException.class);
    }

    /** Without the agent on the command line, Mockito attaches itself at run time and the JDK warns. */
    @Test
    void surefireStartsTheJvmWithMockitosAgent() {
        assertThat(ManagementFactory.getRuntimeMXBean().getInputArguments())
                .anySatisfy(argument -> assertThat(argument).startsWith("-javaagent:").contains("mockito-core"));
    }

    private static byte[] resource(String name) throws IOException {
        try (InputStream in = CoreLibraryTest.class.getResourceAsStream(name)) {
            assertThat(in).as(name).isNotNull();
            return in.readAllBytes();
        }
    }
}
