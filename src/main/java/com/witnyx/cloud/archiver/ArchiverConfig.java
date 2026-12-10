package com.witnyx.cloud.archiver;

import com.witnyx.cloud.feeds.FeedFetcher;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;

/** Provides the archiver's fetcher. */
@Configuration(proxyBeanMethods = false)
public class ArchiverConfig {

    /**
     * The production fetcher: {@code https} only, no redirects (ruling 14). The demo replaces it with one that
     * answers from a recording (plan M9c, ruling M9c-1).
     */
    @Bean
    @Profile("!demo")
    FeedFetcher feedFetcher(ArchiverProperties properties) {
        return FeedFetcher.create(properties.userAgent());
    }
}
