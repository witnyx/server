package com.witnyx.cloud.anchor;

import com.witnyx.cloud.DatabaseTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

import java.time.Duration;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** The application context wires the anchor job; the test profile turns it off and configures no provider. */
@ExtendWith(OutputCaptureExtension.class)
class AnchorConfigTest extends DatabaseTest {

    @Autowired
    AnchorProperties properties;

    @Autowired
    List<ConfiguredTimestampClient> clients;

    @Autowired
    AnchorService service;

    @Autowired
    AnchorJob job;

    @Test
    void theTestProfileTurnsTheJobOffAndConfiguresNoProvider() {
        assertThat(properties).isEqualTo(new AnchorProperties(
                false, "-", Duration.ofHours(1), Duration.ofHours(3), 3, Duration.ofSeconds(20), List.of()));
        assertThat(clients).isEmpty();
    }

    @Test
    void withoutAProviderTheServiceLogsAndDoesNothing(CapturedOutput output) {
        assertThat(service.anchorPending()).isEmpty();
        assertThat(output).contains("anchor: no primary timestamp provider configured");
    }

    @Test
    void theDisabledJobDoesNotRunTheService(CapturedOutput output) {
        job.run();

        assertThat(output).doesNotContain("anchor: no primary timestamp provider configured");
    }
}
