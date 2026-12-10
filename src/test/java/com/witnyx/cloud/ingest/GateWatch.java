package com.witnyx.cloud.ingest;

import jakarta.servlet.Filter;
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletOutputStream;
import jakarta.servlet.WriteListener;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpServletResponseWrapper;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.core.Ordered;

import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

/**
 * Test only: the uploads holding places in the {@link UploadGate}, and the bytes of the parts' temporary files, while
 * an upload's answer is written and once its request is done (plan C5B1, amendment A10 and review ruling R6). A
 * servlet filter on {@code /api/v1/deploys}, before every other one, watches each upload that carries the header
 * {@link #HEADER}: it notes them at the answer's first byte, and again when the whole request is done, after the
 * dispatcher servlet but before Tomcat recycles the request. Import it into a test class and read {@link Seen#next}.
 */
@TestConfiguration(proxyBeanMethods = false)
public class GateWatch {

    /** The request header that names a watched upload. */
    static final String HEADER = "X-Test-Gate-Watch";

    /** Uploads in the receiving gate and in the parse gate at one moment. */
    record Places(int receiving, int parsing) {
    }

    /**
     * What one watched upload saw: the places while its answer was written and afterwards, and the bytes in Tomcat's
     * temporary files at both moments.
     */
    record Sight(String name, Places whileWriting, Places afterwards, long spooledWhileWriting,
                 long spooledAfterwards) {
    }

    /** The sights, in the order the uploads ended. */
    public static final class Seen {

        private final BlockingQueue<Sight> sights = new LinkedBlockingQueue<>();

        /**
         * The sight of the upload named {@code name}, waiting for its request to end on the server's thread (the
         * client may have its answer a moment before). Sights of other uploads are dropped.
         */
        Sight next(String name) throws InterruptedException {
            long deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
            while (true) {
                Sight sight = sights.poll(deadline - System.nanoTime(), TimeUnit.NANOSECONDS);
                if (sight == null) {
                    throw new IllegalStateException("no upload named " + name + " ended");
                }
                if (sight.name().equals(name)) {
                    return sight;
                }
            }
        }
    }

    @Bean
    Seen gateWatchSeen() {
        return new Seen();
    }

    @Bean
    FilterRegistrationBean<Filter> gateWatchFilter(UploadGate gate, Seen seen, ServletContext servletContext) {
        File temporary = (File) servletContext.getAttribute(ServletContext.TEMPDIR);
        Filter filter = (request, response, chain) -> {
            String name = ((HttpServletRequest) request).getHeader(HEADER);
            if (name == null) {
                chain.doFilter(request, response);
                return;
            }
            Places[] whileWriting = {null};
            long[] spooledWhileWriting = {-1};
            HttpServletResponseWrapper watched = new HttpServletResponseWrapper((HttpServletResponse) response) {
                @Override
                public ServletOutputStream getOutputStream() throws IOException {
                    ServletOutputStream out = super.getOutputStream();
                    return new ServletOutputStream() {
                        private void see() {
                            if (whileWriting[0] == null) {
                                whileWriting[0] = places(gate);
                                spooledWhileWriting[0] = spooled(temporary);
                            }
                        }

                        @Override
                        public void write(int b) throws IOException {
                            see();
                            out.write(b);
                        }

                        @Override
                        public void write(byte[] b, int off, int len) throws IOException {
                            see();
                            out.write(b, off, len);
                        }

                        @Override
                        public void flush() throws IOException {
                            out.flush();
                        }

                        @Override
                        public void close() throws IOException {
                            out.close();
                        }

                        @Override
                        public boolean isReady() {
                            return out.isReady();
                        }

                        @Override
                        public void setWriteListener(WriteListener listener) {
                            out.setWriteListener(listener);
                        }
                    };
                }
            };
            try {
                chain.doFilter(request, watched);
            } finally {
                seen.sights.add(new Sight(name, whileWriting[0], places(gate), spooledWhileWriting[0],
                        spooled(temporary)));
            }
        };
        FilterRegistrationBean<Filter> registration = new FilterRegistrationBean<>(filter);
        registration.addUrlPatterns(DeployController.PATH);
        registration.setOrder(Ordered.HIGHEST_PRECEDENCE);
        return registration;
    }

    private static Places places(UploadGate gate) {
        return new Places(gate.receiving(), gate.parsing());
    }

    /** The bytes of the {@code .tmp} files in Tomcat's temporary folder, where it spools parts over 1 MB. */
    private static long spooled(File temporary) {
        try (Stream<Path> files = Files.walk(temporary.toPath())) {
            return files.filter(Files::isRegularFile).filter(file -> file.getFileName().toString().endsWith(".tmp"))
                    .mapToLong(file -> file.toFile().length()).sum();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
