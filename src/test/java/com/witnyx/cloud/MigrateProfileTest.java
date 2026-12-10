package com.witnyx.cloud;

import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.env.PropertySource;
import org.springframework.core.io.ClassPathResource;
import org.springframework.mock.env.MockEnvironment;

import java.io.IOException;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** The one-shot migrate profile applies migrations with the owner credentials and starts nothing else. */
class MigrateProfileTest {

    @Test
    void migrateOnlyIsTrueExactlyWhenTheMigrateProfileIsActive() {
        MockEnvironment withProfile = new MockEnvironment();
        withProfile.setActiveProfiles("migrate");
        assertThat(CloudApplication.migrateOnly(withProfile)).isTrue();
        assertThat(CloudApplication.migrateOnly(new MockEnvironment())).isFalse();
    }

    @Test
    void migrateProfileTurnsOffTheWebServerEveryJobAndTheWebApp() throws IOException {
        List<PropertySource<?>> yaml = new YamlPropertySourceLoader()
                .load("application-migrate.yml", new ClassPathResource("application-migrate.yml"));
        Binder binder = new Binder(ConfigurationPropertySources.from(yaml));
        assertThat(binder.bind("spring.main.web-application-type", String.class).get()).isEqualTo("none");
        assertThat(binder.bind("witnyx.archiver.enabled", Boolean.class).get()).isFalse();
        assertThat(binder.bind("witnyx.archiver.run-on-start", Boolean.class).get()).isFalse();
        assertThat(binder.bind("witnyx.anchor.enabled", Boolean.class).get()).isFalse();
        assertThat(binder.bind("witnyx.ledger.enabled", Boolean.class).get()).isFalse();
        assertThat(binder.bind("witnyx.radar.enabled", Boolean.class).get()).isFalse();
        assertThat(binder.bind("witnyx.alerts.enabled", Boolean.class).get()).isFalse();
        assertThat(binder.bind("witnyx.summary.enabled", Boolean.class).get()).isFalse();
        assertThat(binder.bind("witnyx.web.enabled", Boolean.class).get()).isFalse();
    }
}
