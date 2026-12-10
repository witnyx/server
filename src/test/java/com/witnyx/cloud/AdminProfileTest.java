package com.witnyx.cloud;

import org.junit.jupiter.api.Test;
import org.springframework.boot.Banner;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.env.PropertySource;
import org.springframework.core.io.ClassPathResource;
import org.springframework.mock.env.MockEnvironment;

import java.io.IOException;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** The one-shot admin profile runs one command, starts nothing else, and prints only the command's lines. */
class AdminProfileTest {

    @Test
    void adminOnlyIsTrueExactlyWhenTheAdminProfileIsActive() {
        MockEnvironment admin = new MockEnvironment();
        admin.setActiveProfiles("admin");
        MockEnvironment migrate = new MockEnvironment();
        migrate.setActiveProfiles("migrate");

        assertThat(CloudApplication.adminOnly(admin)).isTrue();
        assertThat(CloudApplication.adminOnly(migrate)).isFalse();
        assertThat(CloudApplication.adminOnly(new MockEnvironment())).isFalse();
    }

    @Test
    void adminProfileTurnsOffTheWebServerTheJobsFlywayTheBannerTheWebAppAndInformationLogs() throws IOException {
        List<PropertySource<?>> yaml = new YamlPropertySourceLoader()
                .load("application-admin.yml", new ClassPathResource("application-admin.yml"));
        Binder binder = new Binder(ConfigurationPropertySources.from(yaml));

        assertThat(binder.bind("spring.main.web-application-type", String.class).get()).isEqualTo("none");
        assertThat(binder.bind("spring.main.banner-mode", Banner.Mode.class).get()).isEqualTo(Banner.Mode.OFF);
        assertThat(binder.bind("logging.level.root", String.class).get()).isEqualTo("WARN");
        assertThat(binder.bind("logging.level", Bindable.mapOf(String.class, String.class)).get())
                .containsEntry("com.witnyx.cloud.evidence.EvidenceIntegrity", "OFF")
                .containsEntry("com.witnyx.cloud.dossier.DossierExporter", "OFF")
                .containsEntry("com.witnyx.cloud.dossier.DossierAssembler", "OFF");
        assertThat(binder.bind("spring.flyway.enabled", Boolean.class).get()).isFalse();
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
