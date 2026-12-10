package com.witnyx.cloud.ingest;

import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.PropertySource;
import org.springframework.core.io.ClassPathResource;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Supplier;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** {@code witnyx.ingest}: the upload caps and the hourly upload limit (rulings 9 and 10). */
class IngestPropertiesTest {

    @Test
    void theProductionDefaultsBind() throws IOException {
        assertThat(bind("application.yml"))
                .isEqualTo(new IngestProperties(60, 50 * 1024 * 1024, 8 * 1024 * 1024, 64 * 1024));
    }

    @Test
    void theTestProfileAllowsMoreUploadsAndSmallerParts() throws IOException {
        assertThat(bind("application-test.yml", "application.yml"))
                .isEqualTo(new IngestProperties(1000, 1024 * 1024, 256 * 1024, 64 * 1024));
    }

    @Test
    void oneIsEnoughForEveryValue() {
        IngestProperties properties = new IngestProperties(1, 1, 1, 1);

        assertThat(properties.uploadsPerHour()).isOne();
        assertThat(properties.maxSbomBytes()).isOne();
        assertThat(properties.maxReportBytes()).isOne();
        assertThat(properties.maxMetadataBytes()).isOne();
    }

    @ParameterizedTest
    @MethodSource("valuesBelowOne")
    void aValueBelowOneIsRefused(Supplier<IngestProperties> properties, String message) {
        assertThatThrownBy(properties::get).isInstanceOf(IllegalArgumentException.class).hasMessage(message);
    }

    static Stream<Arguments> valuesBelowOne() {
        List<Arguments> cases = new ArrayList<>();
        for (int value : new int[] {0, -1}) {
            cases.add(Arguments.of(Named.of("uploads-per-hour " + value,
                            (Supplier<IngestProperties>) () -> new IngestProperties(value, 1, 1, 1)),
                    "witnyx.ingest.uploads-per-hour must be at least 1"));
            cases.add(Arguments.of(Named.of("max-sbom-bytes " + value,
                            (Supplier<IngestProperties>) () -> new IngestProperties(1, value, 1, 1)),
                    "witnyx.ingest.max-sbom-bytes must be at least 1"));
            cases.add(Arguments.of(Named.of("max-report-bytes " + value,
                            (Supplier<IngestProperties>) () -> new IngestProperties(1, 1, value, 1)),
                    "witnyx.ingest.max-report-bytes must be at least 1"));
            cases.add(Arguments.of(Named.of("max-metadata-bytes " + value,
                            (Supplier<IngestProperties>) () -> new IngestProperties(1, 1, 1, value)),
                    "witnyx.ingest.max-metadata-bytes must be at least 1"));
        }
        return cases.stream();
    }

    @Test
    void anInvalidValueStopsTheApplicationFromStarting() {
        new ApplicationContextRunner()
                .withUserConfiguration(BindIngestProperties.class)
                .withPropertyValues(
                        "witnyx.ingest.uploads-per-hour=60",
                        "witnyx.ingest.max-sbom-bytes=52428800",
                        "witnyx.ingest.max-report-bytes=0",
                        "witnyx.ingest.max-metadata-bytes=65536")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).rootCause()
                            .isInstanceOf(IllegalArgumentException.class)
                            .hasMessage("witnyx.ingest.max-report-bytes must be at least 1");
                });
    }

    /** A missing key binds as 0, so it is refused too: the application never runs without a cap. */
    @Test
    void aMissingValueStopsTheApplicationFromStarting() {
        new ApplicationContextRunner()
                .withUserConfiguration(BindIngestProperties.class)
                .withPropertyValues(
                        "witnyx.ingest.uploads-per-hour=60",
                        "witnyx.ingest.max-report-bytes=8388608",
                        "witnyx.ingest.max-metadata-bytes=65536")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).rootCause()
                            .isInstanceOf(IllegalArgumentException.class)
                            .hasMessage("witnyx.ingest.max-sbom-bytes must be at least 1");
                });
    }

    @Configuration(proxyBeanMethods = false)
    @EnableConfigurationProperties(IngestProperties.class)
    static class BindIngestProperties {
    }

    /** Binds {@code witnyx.ingest} from the given YAML files; the first file wins, as a profile's does. */
    private static IngestProperties bind(String... files) throws IOException {
        List<PropertySource<?>> sources = new ArrayList<>();
        for (String file : files) {
            sources.addAll(new YamlPropertySourceLoader().load(file, new ClassPathResource(file)));
        }
        return new Binder(ConfigurationPropertySources.from(sources))
                .bind("witnyx.ingest", IngestProperties.class)
                .get();
    }
}
