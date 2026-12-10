package com.witnyx.cloud.artefact;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.nio.file.Path;

/** {@code witnyx.artefacts.dir}: the root directory of the file artefact store. */
@ConfigurationProperties("witnyx.artefacts")
public record ArtefactProperties(Path dir) {
}
