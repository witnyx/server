package com.witnyx.cloud.testing;

import org.testcontainers.containers.Container;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.utility.DockerImageName;
import org.testcontainers.utility.MountableFile;

import java.io.IOException;
import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * A clean machine for {@code verify.sh} (plan C4, ruling 13): the {@code postgres:18} image, which is Debian with
 * {@code dash} as {@code sh}, {@code mawk} as {@code awk} and OpenSSL 3.5, started with an entrypoint that only waits
 * and with network mode {@code none}. Nothing of the service runs in it. Each {@link #verify} copies the dossier
 * folder to a new path and runs the script from another working directory, as a person would after unzipping.
 */
public final class VerifyContainer implements AutoCloseable {

    /** The longest a command may run, in seconds; {@code timeout} stops a script that would hang. */
    private static final String TIME_LIMIT = "120";

    private final GenericContainer<?> container;
    private final AtomicInteger copies = new AtomicInteger();

    private VerifyContainer(GenericContainer<?> container) {
        this.container = container;
    }

    /** Starts the container; close it when done. */
    @SuppressWarnings("resource")
    public static VerifyContainer start() {
        GenericContainer<?> container = new GenericContainer<>(DockerImageName.parse("postgres:18"))
                .withCreateContainerCmdModifier(cmd -> cmd.withEntrypoint("sleep", "infinity"))
                .withNetworkMode("none");
        container.start();
        return new VerifyContainer(container);
    }

    /**
     * Copies a file or a folder to {@code /copies/<n>/<its name>}, a path no earlier copy used, and returns that
     * path.
     */
    public String copy(Path hostPath) {
        String target = "/copies/" + copies.incrementAndGet() + "/" + hostPath.getFileName();
        container.copyFileToContainer(MountableFile.forHostPath(hostPath), target);
        return target;
    }

    /**
     * Copies {@code dossierFolder} in and runs {@code sh <copy>/verify.sh} from {@code /}, without a trust file;
     * the output is standard output and standard error, interleaved.
     */
    public Result verify(Path dossierFolder) {
        return run("sh", "-c", "cd / && sh \"$0\"/verify.sh 2>&1", copy(dossierFolder));
    }

    /**
     * As {@link #verify(Path)}, with {@code -t <trust file>}: the trust file is copied to its own path, outside the
     * dossier's copy.
     */
    public Result verify(Path dossierFolder, Path trustFile) {
        String trust = copy(trustFile);
        return run("sh", "-c", "cd / && sh \"$0\"/verify.sh -t \"$1\" 2>&1", copy(dossierFolder), trust);
    }

    /** Runs {@code command}, stopped after two minutes; the output is its standard output, then standard error. */
    public Result run(String... command) {
        String[] limited = new String[command.length + 2];
        limited[0] = "timeout";
        limited[1] = TIME_LIMIT;
        System.arraycopy(command, 0, limited, 2, command.length);
        try {
            Container.ExecResult result = container.execInContainer(limited);
            return new Result(result.getExitCode(), result.getStdout() + result.getStderr());
        } catch (IOException e) {
            throw new IllegalStateException("could not run a command in the verify container", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("interrupted while running a command in the verify container", e);
        }
    }

    @Override
    public void close() {
        container.stop();
    }

    /** A command's exit code and output. */
    public record Result(int exitCode, String output) {
    }
}
