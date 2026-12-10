package com.witnyx.cloud.anchor;

import com.witnyx.cloud.time.Sleeper;
import org.junit.jupiter.api.Test;
import org.springframework.scheduling.annotation.Scheduled;

import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;

class AnchorJobTest {

    @Test
    void anchorsWhenEnabled() {
        CountingService service = new CountingService();

        new AnchorJob(service, properties(true)).run();

        assertThat(service.runs).isEqualTo(1);
    }

    @Test
    void doesNothingWhenDisabled() {
        CountingService service = new CountingService();

        new AnchorJob(service, properties(false)).run();

        assertThat(service.runs).isZero();
    }

    @Test
    void runsOnTheConfiguredCronInUtc() throws Exception {
        Scheduled scheduled = AnchorJob.class.getMethod("run").getAnnotation(Scheduled.class);

        assertThat(scheduled.cron()).isEqualTo("${witnyx.anchor.cron}");
        assertThat(scheduled.zone()).isEqualTo("UTC");
    }

    private static AnchorProperties properties(boolean enabled) {
        return new AnchorProperties(
                enabled, "-", Duration.ofHours(1), Duration.ofHours(3), 3, Duration.ofSeconds(20), List.of());
    }

    /** Counts runs instead of anchoring; it never touches the database or the artefact store it lacks. */
    private static final class CountingService extends AnchorService {

        int runs;

        CountingService() {
            super(null, null, List.of(), properties(true), Clock.systemUTC(), Sleeper.real());
        }

        @Override
        public Optional<Anchor> anchorPending() {
            runs++;
            return Optional.empty();
        }
    }
}
