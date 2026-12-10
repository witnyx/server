package com.witnyx.cloud.artefact;

import com.witnyx.cloud.DatabaseTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;

/** The application context provides the file store under {@code witnyx.artefacts.dir}. */
class ArtefactConfigTest extends DatabaseTest {

    @Autowired
    ArtefactStore store;

    @Autowired
    ArtefactProperties properties;

    @Test
    void theTestProfileStoresArtefactsUnderTheTemporaryDirectory() {
        assertThat(properties.dir())
                .isEqualTo(Path.of(System.getProperty("java.io.tmpdir"), "witnyx-test-artefacts"));
        assertThat(properties.dir().resolve("sha256")).isDirectory();
        assertThat(properties.dir().resolve("tmp")).isDirectory();
    }

    @Test
    void theStoreBeanIsTheFileStore() {
        assertThat(store).isInstanceOf(FileArtefactStore.class);

        String sha256 = store.put("artefact bean check".getBytes(StandardCharsets.UTF_8));

        assertThat(store.exists(sha256)).isTrue();
        assertThat(properties.dir().resolve("sha256").resolve(sha256.substring(0, 2))
                .resolve(sha256.substring(2, 4)).resolve(sha256)).isRegularFile();
    }
}
