package com.witnyx.cloud.artefact;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** Provides the artefact store. C1 stores on the local disk (ruling 4). */
@Configuration(proxyBeanMethods = false)
public class ArtefactConfig {

    /** The file store under {@code witnyx.artefacts.dir}; its constructor creates the directories. */
    @Bean
    ArtefactStore artefactStore(ArtefactProperties properties) {
        return new FileArtefactStore(properties.dir());
    }
}
