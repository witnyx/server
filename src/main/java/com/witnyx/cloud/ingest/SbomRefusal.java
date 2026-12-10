package com.witnyx.cloud.ingest;

import java.util.Objects;

/**
 * An SBOM refused at one of {@link SbomValueCount}'s bounds, before the core reads it. The answer is the same for
 * every bound: the contract's {@code 413 too_large} with the SBOM's one message and no {@code field} (plan C5B1,
 * rulings W15 and W20). The bound travels with the refusal only so that {@link DeployController} can name it in a
 * log line, for support (plan C5B2, ruling 14); it never reaches the answer.
 */
final class SbomRefusal extends IngestException {

    private final SbomValueCount.Over bound;

    /** @throws NullPointerException without a bound */
    SbomRefusal(SbomValueCount.Over bound) {
        super(IngestError.TOO_LARGE, null, IngestErrors.SBOM_TOO_MANY_VALUES);
        this.bound = Objects.requireNonNull(bound, "bound");
    }

    /** The bound that the SBOM met. */
    SbomValueCount.Over bound() {
        return bound;
    }
}
