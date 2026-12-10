package com.witnyx.cloud.artefact;

import com.witnyx.cloud.crypto.Sha256;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Optional;
import java.util.Set;

/**
 * The artefact store on a local POSIX file system (ruling 4). An artefact lives at
 * {@code root/sha256/<first 2 hex>/<next 2 hex>/<64 hex>}. A write goes to a temporary file in {@code root/tmp/},
 * which is forced to disk and made read-only ({@code r--r-----}), then renamed into place with
 * {@link StandardCopyOption#ATOMIC_MOVE}; the directories on the way are forced too. A reader therefore sees a
 * whole artefact or none. Two writers of the same content both succeed: the rename replaces a file with the same
 * bytes.
 */
public final class FileArtefactStore implements ArtefactStore {

    private static final Set<PosixFilePermission> READ_ONLY = PosixFilePermissions.fromString("r--r-----");

    private final Path objects;
    private final Path tmp;

    /** Creates {@code root}, {@code root/sha256} and {@code root/tmp} when they are missing. */
    public FileArtefactStore(Path root) {
        try {
            this.objects = Files.createDirectories(root.resolve("sha256"));
            this.tmp = Files.createDirectories(root.resolve("tmp"));
        } catch (IOException e) {
            throw new UncheckedIOException("cannot create the artefact store directories", e);
        }
    }

    @Override
    public String put(byte[] content) {
        String sha256 = Sha256.hex(content);
        Path target = path(sha256);
        Optional<byte[]> existing = read(target, sha256);
        if (existing.isPresent()) {
            check(existing.get(), sha256);
            return sha256;
        }
        try {
            Files.createDirectories(target.getParent());
            Path temp = Files.createTempFile(tmp, sha256.substring(0, 16) + "-", ".tmp");
            try {
                try (FileChannel channel = FileChannel.open(temp, StandardOpenOption.WRITE)) {
                    ByteBuffer buffer = ByteBuffer.wrap(content);
                    while (buffer.hasRemaining()) {
                        channel.write(buffer);
                    }
                    channel.force(true);
                }
                Files.setPosixFilePermissions(temp, READ_ONLY);
                Files.move(temp, target, StandardCopyOption.ATOMIC_MOVE);
                for (Path directory = target.getParent(); !directory.equals(objects.getParent());
                     directory = directory.getParent()) {
                    force(directory);
                }
            } finally {
                Files.deleteIfExists(temp);
            }
        } catch (IOException e) {
            throw new UncheckedIOException("cannot store artefact " + sha256, e);
        }
        return sha256;
    }

    @Override
    public Optional<byte[]> get(String sha256) {
        Optional<byte[]> content = read(path(requireHex(sha256)), sha256);
        content.ifPresent(bytes -> check(bytes, sha256));
        return content;
    }

    @Override
    public boolean exists(String sha256) {
        return Files.isRegularFile(path(requireHex(sha256)));
    }

    /**
     * Streams the stored file as it is, unchecked: the reader hashes the bytes as it reads them and compares the
     * result with {@code sha256} at the end (the dossier exporter does).
     */
    @Override
    public Optional<InputStream> open(String sha256) {
        try {
            return Optional.of(Files.newInputStream(path(requireHex(sha256))));
        } catch (NoSuchFileException e) {
            return Optional.empty();
        } catch (IOException e) {
            throw new UncheckedIOException("cannot read artefact " + sha256, e);
        }
    }

    private Path path(String sha256) {
        return objects.resolve(sha256.substring(0, 2)).resolve(sha256.substring(2, 4)).resolve(sha256);
    }

    /** The stored bytes, or empty when no file has that name. */
    private static Optional<byte[]> read(Path path, String sha256) {
        try {
            return Optional.of(Files.readAllBytes(path));
        } catch (NoSuchFileException e) {
            return Optional.empty();
        } catch (IOException e) {
            throw new UncheckedIOException("cannot read artefact " + sha256, e);
        }
    }

    private static void check(byte[] content, String sha256) {
        if (!Sha256.hex(content).equals(sha256)) {
            throw new ArtefactCorruptedException("artefact " + sha256 + " does not match its hash");
        }
    }

    /** Makes a directory's entries durable, so a renamed file survives a crash. */
    private static void force(Path directory) throws IOException {
        try (FileChannel channel = FileChannel.open(directory, StandardOpenOption.READ)) {
            channel.force(true);
        }
    }

    private static String requireHex(String sha256) {
        if (!Sha256.isHex(sha256)) {
            throw new IllegalArgumentException("not a SHA-256 hex value");
        }
        return sha256;
    }
}
