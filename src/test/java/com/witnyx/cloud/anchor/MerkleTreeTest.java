package com.witnyx.cloud.anchor;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * RFC 9162 section 2.1 against the Certificate Transparency test leaves. The expected values were computed once
 * with an independent Python implementation; the size-8 root equals the published
 * {@code 5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328}.
 */
class MerkleTreeTest {

    private static final HexFormat HEX = HexFormat.of();

    private static final List<byte[]> LEAVES = Stream.of(
                    "", "00", "10", "2021", "3031", "40414243", "5051525354555657",
                    "606162636465666768696a6b6c6d6e6f")
            .map(HEX::parseHex)
            .toList();

    @Test
    void emptyTreeRootIsTheHashOfNothing() {
        assertThat(HEX.formatHex(MerkleTree.root(List.of())))
                .isEqualTo("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }

    @Test
    void leafHashPrefixesAZeroByte() {
        assertThat(MerkleTree.leafHash(HEX.parseHex("2021"))).isEqualTo(sha256(HEX.parseHex("002021")));
    }

    @Test
    void nodeHashPrefixesAOneByte() {
        byte[] left = new byte[32];
        byte[] right = new byte[32];
        Arrays.fill(left, (byte) 0xAA);
        Arrays.fill(right, (byte) 0xBB);
        byte[] joined = new byte[65];
        joined[0] = 0x01;
        System.arraycopy(left, 0, joined, 1, 32);
        System.arraycopy(right, 0, joined, 33, 32);

        assertThat(MerkleTree.nodeHash(left, right)).isEqualTo(sha256(joined));
    }

    @ParameterizedTest(name = "size {0}")
    @CsvSource({
            "1, 6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
            "2, fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
            "3, aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
            "4, d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
            "5, 4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
            "6, 76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
            "7, ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
            "8, 5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328"})
    void rootMatchesTheVector(int size, String expectedRoot) {
        assertThat(HEX.formatHex(MerkleTree.root(LEAVES.subList(0, size)))).isEqualTo(expectedRoot);
    }

    @ParameterizedTest(name = "leaf {0} of {1}")
    @CsvSource(delimiter = '|', value = {
            "0 | 1 | ''",
            "0 | 8 | 96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7"
                    + " 5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e"
                    + " 6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4",
            "5 | 8 | bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b"
                    + " ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0"
                    + " d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
            "2 | 3 | fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
            "1 | 5 | 6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"
                    + " 5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e"
                    + " bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b",
            "6 | 7 | 0ebc5d3437fbe2db158b9f126a1d118e308181031d0a949f8dededebc558ef6a"
                    + " d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
            "4 | 5 | d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7"})
    void inclusionProofMatchesTheVector(int index, int size, String expectedProof) {
        List<String> proof = MerkleTree.inclusionProof(index, LEAVES.subList(0, size)).stream()
                .map(HEX::formatHex)
                .toList();

        assertThat(String.join(" ", proof)).isEqualTo(expectedProof);
    }

    @Test
    void everyLeafVerifiesInEveryTreeUpToEight() {
        for (int size = 1; size <= 8; size++) {
            List<byte[]> leaves = LEAVES.subList(0, size);
            byte[] root = MerkleTree.root(leaves);
            for (int index = 0; index < size; index++) {
                List<byte[]> proof = MerkleTree.inclusionProof(index, leaves);
                assertThat(MerkleTree.verifyInclusion(LEAVES.get(index), index, size, proof, root))
                        .as("leaf %d of %d", index, size)
                        .isTrue();
            }
        }
    }

    @Test
    void aWrongLeafDoesNotVerify() {
        List<byte[]> proof = MerkleTree.inclusionProof(3, LEAVES);

        assertThat(MerkleTree.verifyInclusion(HEX.parseHex("2022"), 3, 8, proof, MerkleTree.root(LEAVES))).isFalse();
    }

    @Test
    void aProofVerifiesAtNoOtherIndex() {
        for (int size = 2; size <= 8; size++) {
            List<byte[]> leaves = LEAVES.subList(0, size);
            byte[] root = MerkleTree.root(leaves);
            for (int index = 0; index < size; index++) {
                List<byte[]> proof = MerkleTree.inclusionProof(index, leaves);
                for (int other = 0; other < size; other++) {
                    if (other != index) {
                        assertThat(MerkleTree.verifyInclusion(LEAVES.get(index), other, size, proof, root))
                                .as("leaf %d of %d claimed at %d", index, size, other)
                                .isFalse();
                    }
                }
            }
        }
    }

    @Test
    void aTruncatedProofDoesNotVerify() {
        for (int size = 2; size <= 8; size++) {
            List<byte[]> leaves = LEAVES.subList(0, size);
            byte[] root = MerkleTree.root(leaves);
            for (int index = 0; index < size; index++) {
                List<byte[]> proof = MerkleTree.inclusionProof(index, leaves);
                List<byte[]> truncated = proof.subList(0, proof.size() - 1);
                assertThat(MerkleTree.verifyInclusion(LEAVES.get(index), index, size, truncated, root))
                        .as("leaf %d of %d", index, size)
                        .isFalse();
            }
        }
    }

    @Test
    void aProofWithAnExtraHashDoesNotVerify() {
        byte[] root = MerkleTree.root(LEAVES);
        List<byte[]> longer = new ArrayList<>(MerkleTree.inclusionProof(5, LEAVES));
        longer.add(root);

        assertThat(MerkleTree.verifyInclusion(LEAVES.get(5), 5, 8, longer, root)).isFalse();
    }

    @Test
    void aWrongRootDoesNotVerify() {
        byte[] root = MerkleTree.root(LEAVES);
        root[31] ^= 0x01;

        assertThat(MerkleTree.verifyInclusion(LEAVES.get(5), 5, 8, MerkleTree.inclusionProof(5, LEAVES), root))
                .isFalse();
    }

    @Test
    void anIndexOutsideTheTreeIsRefused() {
        List<byte[]> proof = MerkleTree.inclusionProof(0, LEAVES);
        byte[] root = MerkleTree.root(LEAVES);

        assertThatThrownBy(() -> MerkleTree.inclusionProof(-1, LEAVES)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> MerkleTree.inclusionProof(8, LEAVES)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> MerkleTree.inclusionProof(0, List.of())).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> MerkleTree.verifyInclusion(LEAVES.get(0), 8, 8, proof, root))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> MerkleTree.verifyInclusion(LEAVES.get(0), -1, 8, proof, root))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> MerkleTree.verifyInclusion(LEAVES.get(0), 0, 0, proof, root))
                .isInstanceOf(IllegalArgumentException.class);
    }

    private static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
