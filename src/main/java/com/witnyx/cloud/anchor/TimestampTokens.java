package com.witnyx.cloud.anchor;

import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.tsp.TSPException;
import org.bouncycastle.tsp.TimeStampToken;

import java.io.ByteArrayInputStream;
import java.security.GeneralSecurityException;
import java.security.cert.CertPathBuilder;
import java.security.cert.CertStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.CertificateParsingException;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.PKIXBuilderParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CertSelector;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Date;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * The checks of an RFC 3161 token that {@link Rfc3161TimestampClient} makes when an anchor is written and
 * {@code evidence.EvidenceIntegrity} makes again later (plan C4): one copy, so a change to a rule reaches both.
 * Static methods only.
 *
 * <p>Each method reports a failed check by its result or by the checked exception it declares. Unchecked exceptions
 * that BouncyCastle throws on malformed input pass through: each caller decides what they mean. Nothing here logs,
 * and nothing here puts token or certificate text into a message.
 */
public final class TimestampTokens {

    /** What {@link #checkSignature} found, in the order it checks. */
    public enum SignatureCheck {
        /** The certificate has the critical timeStamping usage, and the token's signature verifies with it. */
        VALID,
        /** The certificate lacks the critical extended key usage timeStamping (RFC 3161 section 2.3). */
        NO_TIMESTAMPING_USAGE,
        /** The signature does not verify with the certificate, or BouncyCastle's own checks refused it. */
        DOES_NOT_VERIFY
    }

    private TimestampTokens() {
    }

    /** The certificates the token carries, in the order it carries them. */
    public static List<X509Certificate> certificatesIn(TimeStampToken token) throws CertificateException {
        JcaX509CertificateConverter converter = new JcaX509CertificateConverter();
        List<X509Certificate> certificates = new ArrayList<>();
        for (X509CertificateHolder holder : token.getCertificates().getMatches(null)) {
            certificates.add(converter.getCertificate(holder));
        }
        return certificates;
    }

    /** The certificates of a PEM file, in file order; empty when the file is empty. */
    public static List<X509Certificate> certificatesIn(byte[] pem) throws CertificateException {
        List<X509Certificate> certificates = new ArrayList<>();
        for (Certificate certificate : CertificateFactory.getInstance("X.509")
                .generateCertificates(new ByteArrayInputStream(pem))) {
            certificates.add((X509Certificate) certificate);
        }
        return certificates;
    }

    /**
     * The certificate the token's signer ID names, among the certificates it carries; empty when the token does not
     * carry it.
     *
     * @throws CertificateException when the token carries it but it cannot be read
     */
    @SuppressWarnings("unchecked")
    public static Optional<X509Certificate> signerCertificate(TimeStampToken token) throws CertificateException {
        Collection<X509CertificateHolder> matches = token.getCertificates().getMatches(token.getSID());
        if (matches.isEmpty()) {
            return Optional.empty();
        }
        return Optional.of(new JcaX509CertificateConverter().getCertificate(matches.iterator().next()));
    }

    /**
     * Checks, in this order, that {@code signer} has the critical extended key usage timeStamping, and that the
     * token's signature verifies with it. BouncyCastle's {@code validate} also checks that the certificate matches
     * the signed ESS certificate ID, that its only extended key usage is timeStamping, and that it was valid at
     * {@code genTime}.
     */
    public static SignatureCheck checkSignature(TimeStampToken token, X509Certificate signer) {
        if (!hasTimestampingUsage(signer)) {
            return SignatureCheck.NO_TIMESTAMPING_USAGE;
        }
        try {
            token.validate(new JcaSimpleSignerInfoVerifierBuilder().build(signer));
            return SignatureCheck.VALID;
        } catch (OperatorCreationException | TSPException e) {
            return SignatureCheck.DOES_NOT_VERIFY;
        }
    }

    /** A real authority sends one to three certificates; a token with more is untrusted (scan F16). */
    static final int MAX_CERTIFICATES = 8;

    /** The longest PKIX path from the signer to a trust anchor that is tried (scan F16). */
    private static final int MAX_PATH_LENGTH = 4;

    /**
     * True when a PKIX path leads from {@code signer}, through the certificates the token carries, to one of
     * {@code trustAnchors}, with every certificate valid at {@code at}. Revocation is not checked. An empty set of
     * trust anchors gives false, and so does a token that carries more than {@link #MAX_CERTIFICATES} certificates:
     * that is refused before any path is built, because the search over many certificates of one subject and key
     * has no practical bound.
     */
    public static boolean chainsTo(X509Certificate signer, TimeStampToken token, Set<TrustAnchor> trustAnchors,
                                   Instant at) {
        try {
            List<X509Certificate> carried = certificatesIn(token);
            if (carried.size() > MAX_CERTIFICATES) {
                return false;
            }
            X509CertSelector target = new X509CertSelector();
            target.setCertificate(signer);
            PKIXBuilderParameters parameters = new PKIXBuilderParameters(trustAnchors, target);
            parameters.setRevocationEnabled(false);
            parameters.setMaxPathLength(MAX_PATH_LENGTH);
            parameters.setDate(Date.from(at));
            parameters.addCertStore(CertStore.getInstance("Collection",
                    new CollectionCertStoreParameters(carried)));
            CertPathBuilder.getInstance("PKIX").build(parameters);
            return true;
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    /** RFC 3161 section 2.3: the extended key usage is critical and names timeStamping. */
    private static boolean hasTimestampingUsage(X509Certificate signer) {
        Set<String> critical = signer.getCriticalExtensionOIDs();
        List<String> usages;
        try {
            usages = signer.getExtendedKeyUsage();
        } catch (CertificateParsingException e) {
            usages = null;
        }
        return critical != null && critical.contains(Extension.extendedKeyUsage.getId())
                && usages != null && usages.contains(KeyPurposeId.id_kp_timeStamping.getId());
    }
}
