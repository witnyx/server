package com.witnyx.cloud.archiver;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.feeds.FeedFetcher;
import com.witnyx.cloud.feeds.FetchException;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.net.URI;
import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

/** The archiver beans in the application context, under the test profile. */
class ArchiverConfigTest extends DatabaseTest {

    @Autowired
    ArchiverProperties properties;

    @Autowired
    FeedFetcher fetcher;

    @Autowired
    Archiver archiver;

    @Autowired
    EvidenceLog evidence;

    @Test
    void theTestProfileKeepsTheArchiverDisabledWithNoSources() {
        assertThat(properties.enabled()).isFalse();
        assertThat(properties.runOnStart()).isFalse();
        assertThat(properties.cron()).isEqualTo("-");
        assertThat(properties.staleAfter()).isEqualTo(Duration.ofHours(6));
        assertThat(properties.sources()).isEmpty();
        assertThat(properties.attempts()).isEqualTo(3);
        assertThat(properties.retryDelay()).isEqualTo(Duration.ofMinutes(1));
        assertThat(properties.userAgent()).isEqualTo("witnyx-server (+https://github.com/witnyx/server)");
    }

    @Test
    void theFetcherBeanIsTheProductionFetcherThatRefusesPlainHttp() {
        FetchException e = catchThrowableOfType(FetchException.class,
                () -> fetcher.fetch(URI.create("http://127.0.0.1:9/feed.json"), "application/json", 100));

        assertThat(e).isNotNull();
        assertThat(e.kind()).isEqualTo(FetchException.Kind.REFUSED_URL);
    }

    @Test
    void theArchiverBeanWithNoSourcesRecordsNothing() {
        long chain = evidence.systemChainId();
        long headBefore = evidence.head(chain).map(EvidenceEntry::seq).orElse(0L);

        assertThat(archiver.runAll()).isEmpty();

        assertThat(evidence.head(chain).map(EvidenceEntry::seq).orElse(0L)).isEqualTo(headBefore);
    }
}
