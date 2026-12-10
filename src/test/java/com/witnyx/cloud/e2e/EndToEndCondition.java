package com.witnyx.cloud.e2e;

import org.junit.jupiter.api.extension.ConditionEvaluationResult;
import org.junit.jupiter.api.extension.ExecutionCondition;
import org.junit.jupiter.api.extension.ExtensionContext;

import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Runs the end-to-end tests only when they are asked for, with {@code -Dwitnyx.e2e=true}, and the web app is
 * built where Maven copies it (plan C5A, ruling 21). Otherwise JUnit skips the whole class before it is loaded for a
 * run, so neither the database container, the application nor a browser starts, and Surefire reports each of its
 * tests as skipped.
 */
public final class EndToEndCondition implements ExecutionCondition {

    /** The switch that asks for the end-to-end tests. */
    static final String SWITCH = "witnyx.e2e";

    /** The web app's page, where Maven copies pnpm's build (plan C5A, ruling 3). */
    public static final Path WEB_BUILD = Path.of("target/classes/static/index.html");

    @Override
    public ConditionEvaluationResult evaluateExecutionCondition(ExtensionContext context) {
        if (!Boolean.getBoolean(SWITCH)) {
            return ConditionEvaluationResult.disabled("end-to-end tests run only with -D" + SWITCH + "=true");
        }
        if (!Files.isRegularFile(WEB_BUILD)) {
            return ConditionEvaluationResult.disabled("end-to-end tests need the web build: pnpm --dir web run build,"
                    + " then Maven copies it to " + WEB_BUILD);
        }
        return ConditionEvaluationResult.enabled("asked for, and the web app is built");
    }
}
