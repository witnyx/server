package com.witnyx.cloud.web;

import java.time.Instant;

/**
 * One environment of a service: its latest upload whose event is {@code deploy} (plan C5A, interface 4). An
 * environment that has only had {@code release} events is not listed.
 *
 * @param name          the environment, outside text, through {@code TerminalText.safe}
 * @param lastDeployAt  when the service recorded that upload (its entry's {@code recordedAt})
 * @param lastDeploySeq that upload's entry in the tenant chain
 */
public record EnvironmentView(String name, Instant lastDeployAt, long lastDeploySeq) {
}
