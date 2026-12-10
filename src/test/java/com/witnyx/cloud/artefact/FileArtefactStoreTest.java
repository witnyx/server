package com.witnyx.cloud.artefact;

import com.witnyx.cloud.crypto.Sha256;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Random;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assumptions.assumeThat;

class FileArtefactStoreTest {

    private static final String ABC_SHA = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    @TempDir
    Path dir;

    private Path root;
    private FileArtefactStore store;

    @BeforeEach
    void setUp() {
        root = dir.resolve("store");
        store = new FileArtefactStore(root);
    }

    private Path stored(String sha256) {
        return root.resolve("sha256").resolve(sha256.substring(0, 2)).resolve(sha256.substring(2, 4)).resolve(sha256);
    }

    private static byte[] ascii(String text) {
        return text.getBytes(StandardCharsets.US_ASCII);
    }

    /** Replaces a stored file's bytes, as someone with access to the disk could. */
    private void corrupt(String sha256, String replacement) throws IOException {
        Path file = stored(sha256);
        Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
        Files.write(file, ascii(replacement));
    }

    private List<String> filesUnder(Path path) throws IOException {
        try (Stream<Path> walk = Files.walk(path)) {
            return walk.filter(Files::isRegularFile).map(p -> root.relativize(p).toString()).sorted().toList();
        }
    }

    @Test
    void theConstructorCreatesTheStoreDirectories() {
        assertThat(root.resolve("sha256")).isDirectory();
        assertThat(root.resolve("tmp")).isDirectory();
    }

    @Test
    void putReturnsTheSha256AndGetReturnsTheSameBytes() {
        String sha256 = store.put(ascii("abc"));

        assertThat(sha256).isEqualTo(ABC_SHA);
        assertThat(store.exists(sha256)).isTrue();
        assertThat(store.get(sha256)).hasValueSatisfying(bytes -> assertThat(bytes).isEqualTo(ascii("abc")));
    }

    @Test
    void storesTheEmptyArtefact() {
        String sha256 = store.put(new byte[0]);

        assertThat(sha256).isEqualTo("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assertThat(store.get(sha256)).hasValueSatisfying(bytes -> assertThat(bytes).isEmpty());
    }

    @Test
    void filesLiveUnderTheirHashInTwoLevelsOfShardsAndNothingStaysInTmp() throws IOException {
        store.put(ascii("abc"));

        assertThat(stored(ABC_SHA)).isRegularFile();
        assertThat(filesUnder(root)).containsExactly("sha256/ba/78/" + ABC_SHA);
        try (Stream<Path> tmp = Files.list(root.resolve("tmp"))) {
            assertThat(tmp).isEmpty();
        }
    }

    @Test
    void storedFilesAreReadOnly() throws IOException {
        store.put(ascii("abc"));

        assertThat(Files.getPosixFilePermissions(stored(ABC_SHA)))
                .isEqualTo(PosixFilePermissions.fromString("r--r-----"));
    }

    @Test
    void putIsIdempotentAndLeavesTheStoredFileAlone() throws IOException {
        String first = store.put(ascii("abc"));
        BasicFileAttributes before = Files.readAttributes(stored(first), BasicFileAttributes.class);

        String second = store.put(ascii("abc"));

        BasicFileAttributes after = Files.readAttributes(stored(first), BasicFileAttributes.class);
        assertThat(second).isEqualTo(first);
        assertThat(after.fileKey()).isEqualTo(before.fileKey());
        assertThat(after.lastModifiedTime()).isEqualTo(before.lastModifiedTime());
        assertThat(filesUnder(root)).hasSize(1);
    }

    @Test
    void aCorruptedFileIsDetectedOnGet() throws IOException {
        String sha256 = store.put(ascii("abc"));
        corrupt(sha256, "evil");

        assertThatThrownBy(() -> store.get(sha256))
                .isInstanceOf(ArtefactCorruptedException.class)
                .hasMessage("artefact " + sha256 + " does not match its hash");
    }

    @Test
    void aCorruptedFileIsDetectedOnARepeatedPutAndKeptAsFound() throws IOException {
        String sha256 = store.put(ascii("abc"));
        corrupt(sha256, "evil");

        assertThatThrownBy(() -> store.put(ascii("abc")))
                .isInstanceOf(ArtefactCorruptedException.class)
                .hasMessage("artefact " + sha256 + " does not match its hash");
        assertThat(Files.readAllBytes(stored(sha256))).isEqualTo(ascii("evil"));
    }

    @Test
    void aMissingHashIsEmptyAndDoesNotExist() {
        assertThat(store.get(ABC_SHA)).isEmpty();
        assertThat(store.exists(ABC_SHA)).isFalse();
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {
            "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015a",
            "../../../../../../../../../../../../../../../../../../../../../.",
            "gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg"})
    void refusesAnythingButASha256Hex(String sha256) {
        assertThatThrownBy(() -> store.get(sha256))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("not a SHA-256 hex value");
        assertThatThrownBy(() -> store.exists(sha256))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("not a SHA-256 hex value");
    }

    @Test
    void concurrentPutsOfTheSameContentAllSucceed() throws Exception {
        byte[] content = new byte[1 << 20];
        new Random(42).nextBytes(content);
        String expected = Sha256.hex(content);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<String>> results = new ArrayList<>();

        try (ExecutorService pool = Executors.newVirtualThreadPerTaskExecutor()) {
            for (int i = 0; i < 16; i++) {
                results.add(pool.submit(() -> {
                    start.await();
                    return store.put(content.clone());
                }));
            }
            start.countDown();
            for (Future<String> result : results) {
                assertThat(result.get(60, TimeUnit.SECONDS)).isEqualTo(expected);
            }
        }

        assertThat(store.get(expected)).hasValueSatisfying(bytes -> assertThat(bytes).isEqualTo(content));
        assertThat(filesUnder(root)).containsExactly("sha256/" + expected.substring(0, 2) + "/"
                + expected.substring(2, 4) + "/" + expected);
    }

    @Test
    void openStreamsTheStoredBytes() throws IOException {
        byte[] content = new byte[300_000];
        new Random(7).nextBytes(content);
        String sha256 = store.put(content);

        try (InputStream in = store.open(sha256).orElseThrow()) {
            assertThat(in.readAllBytes()).isEqualTo(content);
        }
    }

    @Test
    void openIsEmptyForAMissingArtefact() {
        assertThat(store.open(ABC_SHA)).isEmpty();
    }

    /** The reader of a stream checks the hash as it reads; the store hands over the file as it is. */
    @Test
    void openStreamsACorruptedFileAsFoundForItsReaderToCheck() throws IOException {
        String sha256 = store.put(ascii("abc"));
        corrupt(sha256, "abd");

        try (InputStream in = store.open(sha256).orElseThrow()) {
            assertThat(in.readAllBytes()).isEqualTo(ascii("abd"));
        }
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {
            "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015a",
            "../../../../../../../../../../../../../../../../../../../../../.",
            "gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg"})
    void openRefusesAnythingButASha256Hex(String sha256) {
        assertThatThrownBy(() -> store.open(sha256))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("not a SHA-256 hex value");
    }

    /** A store without a stream of its own opens the bytes {@code get} returns, checked as {@code get} checks them. */
    @Test
    void theDefaultOpenReadsThroughGet() throws IOException {
        String sha256 = store.put(ascii("abc"));
        ArtefactStore throughGet = new ArtefactStore() {
            @Override
            public String put(byte[] content) {
                return store.put(content);
            }

            @Override
            public Optional<byte[]> get(String hash) {
                return store.get(hash);
            }

            @Override
            public boolean exists(String hash) {
                return store.exists(hash);
            }
        };

        try (InputStream in = throughGet.open(sha256).orElseThrow()) {
            assertThat(in.readAllBytes()).isEqualTo(ascii("abc"));
        }
        assertThat(throughGet.open(Sha256.hex(ascii("absent")))).isEmpty();
        corrupt(sha256, "abd");
        assertThatThrownBy(() -> throughGet.open(sha256)).isInstanceOf(ArtefactCorruptedException.class);
    }

    @Test
    void aFailedWriteLeavesNothingInTmp() throws IOException {
        assumeThat(System.getProperty("user.name")).as("root ignores file permissions").isNotEqualTo("root");
        Path shard = Files.createDirectories(root.resolve("sha256/ba/78"));
        Files.setPosixFilePermissions(shard, PosixFilePermissions.fromString("r-x------"));
        try {
            assertThatThrownBy(() -> store.put(ascii("abc")))
                    .isInstanceOf(UncheckedIOException.class)
                    .hasMessage("cannot store artefact " + ABC_SHA);
            try (Stream<Path> tmp = Files.list(root.resolve("tmp"))) {
                assertThat(tmp).isEmpty();
            }
        } finally {
            Files.setPosixFilePermissions(shard, PosixFilePermissions.fromString("rwx------"));
        }
    }
}
