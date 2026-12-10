package com.witnyx.cloud.ingest;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.web.ErrorProperties;
import org.springframework.boot.autoconfigure.web.ErrorProperties.IncludeAttribute;
import org.springframework.boot.autoconfigure.web.WebProperties;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.boot.servlet.autoconfigure.MultipartProperties;
import org.springframework.core.env.PropertySource;
import org.springframework.core.io.ClassPathResource;
import org.springframework.util.unit.DataSize;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The configuration the Ingest API relies on, read from the YAML files: the multipart limits and lazy parsing
 * (ruling 10), and Boot's error answers, which must keep their defaults of no message, stack trace or exception.
 */
class IngestConfigTest {

    @Test
    void theProductionMultipartLimitsAreLazyAndJustAboveTheCaps() throws IOException {
        Binder binder = binder("application.yml");

        MultipartProperties multipart = binder.bind("spring.servlet.multipart", MultipartProperties.class).get();
        IngestProperties caps = binder.bind("witnyx.ingest", IngestProperties.class).get();

        assertThat(multipart.isEnabled()).isTrue();
        assertThat(multipart.isResolveLazily()).isTrue();
        assertThat(multipart.getMaxFileSize()).isEqualTo(DataSize.ofMegabytes(51));
        assertThat(multipart.getMaxRequestSize()).isEqualTo(DataSize.ofMegabytes(60));
        assertThat(multipart.getFileSizeThreshold()).isEqualTo(DataSize.ofMegabytes(1));
        assertThat(multipart.getLocation()).isNull();
        assertThat(multipart.getMaxFileSize().toBytes())
                .isGreaterThan(caps.maxSbomBytes())
                .isGreaterThan(caps.maxReportBytes())
                .isGreaterThan(caps.maxMetadataBytes());
        assertThat(multipart.getMaxRequestSize().toBytes())
                .isGreaterThan(caps.maxSbomBytes() + caps.maxReportBytes() + caps.maxMetadataBytes());
    }

    @Test
    void theTestProfileKeepsTheSameMultipartLimits() throws IOException {
        MultipartProperties production = binder("application.yml")
                .bind("spring.servlet.multipart", MultipartProperties.class).get();
        MultipartProperties test = binder("application-test.yml", "application.yml")
                .bind("spring.servlet.multipart", MultipartProperties.class).get();

        assertThat(test).usingRecursiveComparison().isEqualTo(production);
    }

    /**
     * {@code spring.web.error.*} in Boot 4 ({@code server.error.*} before): both files keep Boot's defaults, except
     * that the path is left out too (plan C3: an acknowledge link's path holds its token).
     */
    @Test
    void bootsErrorAnswersKeepTheirDefaults() throws IOException {
        for (Binder binder : List.of(binder("application.yml"), binder("application-test.yml", "application.yml"))) {
            ErrorProperties error = binder.bindOrCreate("spring.web", WebProperties.class).getError();

            assertThat(error.getIncludeMessage()).isEqualTo(IncludeAttribute.NEVER);
            assertThat(error.getIncludeStacktrace()).isEqualTo(IncludeAttribute.NEVER);
            assertThat(error.isIncludeException()).isFalse();
            assertThat(error.getIncludeBindingErrors()).isEqualTo(IncludeAttribute.NEVER);
            assertThat(error.getIncludePath()).isEqualTo(IncludeAttribute.NEVER);
        }
    }

    /** Binds from the given YAML files; the first file wins, as a profile's does. */
    private static Binder binder(String... files) throws IOException {
        List<PropertySource<?>> sources = new ArrayList<>();
        for (String file : files) {
            sources.addAll(new YamlPropertySourceLoader().load(file, new ClassPathResource(file)));
        }
        return new Binder(ConfigurationPropertySources.from(sources));
    }
}
