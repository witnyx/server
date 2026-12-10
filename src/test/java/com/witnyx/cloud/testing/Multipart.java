package com.witnyx.cloud.testing;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.UUID;

/**
 * Builds a {@code multipart/form-data} body (RFC 7578) for {@code POST /api/v1/deploys}, in tests and as the
 * reference for plan U's client. The parts go in the order added; the body ends with the closing delimiter.
 *
 * <p>{@link #part(String, byte[])} gives every part a file name and the type {@code application/octet-stream}. The
 * server ignores both, but Tomcat reads a part without a file name as a form field, and form fields together may not
 * exceed its form limit of 72 KiB ({@code server.tomcat.max-http-form-post-size}), which most SBOMs would.
 */
public final class Multipart {

    private final String boundary = "witnyx-" + UUID.randomUUID();
    private final ByteArrayOutputStream parts = new ByteArrayOutputStream();

    /** Adds a part with the file name {@code name}. */
    public Multipart part(String name, byte[] content) {
        return part(name, name, content);
    }

    /**
     * Adds a part. A null {@code fileName} leaves the file name out.
     *
     * @throws IllegalArgumentException for a name or file name that is not printable ASCII without {@code "} and
     *                                  {@code \}
     */
    public Multipart part(String name, String fileName, byte[] content) {
        StringBuilder head = new StringBuilder()
                .append("--").append(boundary).append("\r\n")
                .append("Content-Disposition: form-data; name=\"").append(quotable(name)).append('"');
        if (fileName != null) {
            head.append("; filename=\"").append(quotable(fileName)).append('"');
        }
        head.append("\r\nContent-Type: application/octet-stream\r\n\r\n");
        parts.writeBytes(head.toString().getBytes(StandardCharsets.US_ASCII));
        parts.writeBytes(content);
        parts.writeBytes(new byte[] {'\r', '\n'});
        return this;
    }

    /** The request's {@code Content-Type}, with this body's boundary. */
    public String contentType() {
        return "multipart/form-data; boundary=" + boundary;
    }

    /** The body: every part added so far, then the closing delimiter. */
    public byte[] body() {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.writeBytes(parts.toByteArray());
        body.writeBytes(("--" + boundary + "--\r\n").getBytes(StandardCharsets.US_ASCII));
        return body.toByteArray();
    }

    private static String quotable(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x20 || c > 0x7E || c == '"' || c == '\\') {
                throw new IllegalArgumentException("part names and file names must be printable ASCII without quotes");
            }
        }
        return value;
    }
}
