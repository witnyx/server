package com.witnyx.cloud.demo;

import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.http.InvalidMediaTypeException;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;

/**
 * The demo's timestamp authority at its own address (plan M9c, ruling M9c-5): {@code POST} a DER
 * {@code TimeStampReq} as {@code application/timestamp-query}, of at most
 * {@value DemoTimestampAuthority#MAX_QUERY_BYTES} bytes, and get the DER {@code TimeStampResp} as
 * {@code application/timestamp-reply}. A query of another type is {@code 415}; one that declares more bytes, or sends
 * more, is {@code 413}, and no more than one byte over the limit is read. A query that does not parse is still
 * answered by the authority, with a rejection. The answers are written here, never through an exception, so the
 * demo's chain ({@link DemoWebConfig#demoChain}) gives each one its headers. It logs nothing.
 */
@RestController
@Profile("demo")
public class DemoTimestampController {

    /** The authority's address; the demo's timestamp client posts to it on the app's own port. */
    public static final String PATH = "/demo/tsa";

    static final MediaType QUERY = new MediaType("application", "timestamp-query");
    static final MediaType REPLY = new MediaType("application", "timestamp-reply");

    private final DemoTimestampAuthority authority;

    public DemoTimestampController(DemoTimestampAuthority authority) {
        this.authority = authority;
    }

    @PostMapping(PATH)
    ResponseEntity<byte[]> timestamp(HttpServletRequest request) throws IOException {
        if (!isQuery(request.getContentType())) {
            return ResponseEntity.status(HttpStatus.UNSUPPORTED_MEDIA_TYPE).build();
        }
        if (request.getContentLengthLong() > DemoTimestampAuthority.MAX_QUERY_BYTES) {
            return ResponseEntity.status(HttpStatus.CONTENT_TOO_LARGE).build();
        }
        byte[] query = request.getInputStream().readNBytes(DemoTimestampAuthority.MAX_QUERY_BYTES + 1);
        if (query.length > DemoTimestampAuthority.MAX_QUERY_BYTES) {
            return ResponseEntity.status(HttpStatus.CONTENT_TOO_LARGE).build();
        }
        return ResponseEntity.ok().contentType(REPLY).body(authority.respond(query));
    }

    private static boolean isQuery(@Nullable String contentType) {
        if (contentType == null) {
            return false;
        }
        try {
            return QUERY.equalsTypeAndSubtype(MediaType.parseMediaType(contentType));
        } catch (InvalidMediaTypeException malformed) {
            return false;
        }
    }
}
