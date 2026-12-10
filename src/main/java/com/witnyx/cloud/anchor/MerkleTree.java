package com.witnyx.cloud.anchor;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.List;

/**
 * The RFC 9162 section 2.1 Merkle tree with SHA-256: the tree hash (section 2.1.1), inclusion proofs (2.1.3.1)
 * and their verification (2.1.3.2). Leaves are hashed with a {@code 0x00} prefix and inner nodes with
 * {@code 0x01}, so a leaf can never pass for an inner node (spec section 6.2).
 *
 * <p>A proof binds the leaf, its index and the root. It does not fully bind the tree size: for a leaf in the
 * left, complete part of the tree, the same proof verifies for several sizes. The size must therefore come from
 * the anchor record, never from whoever presents the proof.
 */
public final class MerkleTree {

    private MerkleTree() {
    }

    /** SHA-256(0x00 || leafData). */
    public static byte[] leafHash(byte[] leafData) {
        MessageDigest digest = sha256();
        digest.update((byte) 0x00);
        digest.update(leafData);
        return digest.digest();
    }

    /** SHA-256(0x01 || left || right). */
    public static byte[] nodeHash(byte[] left, byte[] right) {
        MessageDigest digest = sha256();
        digest.update((byte) 0x01);
        digest.update(left);
        digest.update(right);
        return digest.digest();
    }

    /** The tree hash of {@code leaves} (leaf data, not leaf hashes). The empty tree's hash is SHA-256 of nothing. */
    public static byte[] root(List<byte[]> leaves) {
        if (leaves.isEmpty()) {
            return sha256().digest();
        }
        return subtreeHash(leaves);
    }

    /**
     * The audit path for the leaf at {@code index}, nearest the leaf first, as RFC 9162 PATH(m, D[n]) lists it.
     *
     * @throws IllegalArgumentException when {@code index} is outside the tree
     */
    public static List<byte[]> inclusionProof(int index, List<byte[]> leaves) {
        if (index < 0 || index >= leaves.size()) {
            throw new IllegalArgumentException("index " + index + " is outside a tree of " + leaves.size() + " leaves");
        }
        List<byte[]> proof = new ArrayList<>();
        appendPath(index, leaves, proof);
        return List.copyOf(proof);
    }

    /**
     * Whether {@code proof} shows that {@code leafData} is the leaf at {@code index} of the tree of
     * {@code treeSize} leaves whose hash is {@code root} (RFC 9162 section 2.1.3.2).
     *
     * @throws IllegalArgumentException when {@code index} is outside the tree
     */
    public static boolean verifyInclusion(byte[] leafData, int index, int treeSize, List<byte[]> proof, byte[] root) {
        if (index < 0 || index >= treeSize) {
            throw new IllegalArgumentException("index " + index + " is outside a tree of " + treeSize + " leaves");
        }
        long fn = index;
        long sn = treeSize - 1L;
        byte[] r = leafHash(leafData);
        for (byte[] p : proof) {
            if (sn == 0) {
                return false;
            }
            if ((fn & 1) == 1 || fn == sn) {
                r = nodeHash(p, r);
                while (fn != 0 && (fn & 1) == 0) {
                    fn >>= 1;
                    sn >>= 1;
                }
            } else {
                r = nodeHash(r, p);
            }
            fn >>= 1;
            sn >>= 1;
        }
        return sn == 0 && MessageDigest.isEqual(r, root);
    }

    /** MTH(D[n]) for a non-empty list. */
    private static byte[] subtreeHash(List<byte[]> leaves) {
        int n = leaves.size();
        if (n == 1) {
            return leafHash(leaves.getFirst());
        }
        int k = largestPowerOfTwoBelow(n);
        return nodeHash(subtreeHash(leaves.subList(0, k)), subtreeHash(leaves.subList(k, n)));
    }

    /** PATH(m, D[n]): the path within the subtree that holds the leaf, then the hash of the other subtree. */
    private static void appendPath(int m, List<byte[]> leaves, List<byte[]> proof) {
        int n = leaves.size();
        if (n == 1) {
            return;
        }
        int k = largestPowerOfTwoBelow(n);
        if (m < k) {
            appendPath(m, leaves.subList(0, k), proof);
            proof.add(subtreeHash(leaves.subList(k, n)));
        } else {
            appendPath(m - k, leaves.subList(k, n), proof);
            proof.add(subtreeHash(leaves.subList(0, k)));
        }
    }

    /** The largest power of two strictly less than {@code n}, for {@code n >= 2}. */
    private static int largestPowerOfTwoBelow(int n) {
        return Integer.highestOneBit(n - 1);
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("every Java runtime provides SHA-256", e);
        }
    }
}
