package com.witnyx.cloud.testing;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A small SMTP server for tests (plan C3, Task 6), on {@code 127.0.0.1} and a free port. It speaks plain SMTP only:
 * {@code EHLO}, {@code HELO}, {@code MAIL}, {@code RCPT}, {@code DATA} (with dot-unstuffing), {@code RSET},
 * {@code NOOP} and {@code QUIT}; no TLS, no authentication, no extensions. It serves one connection at a time and
 * records every message it accepts. A test can tell it to answer a code of its choice at one stage, or to close the
 * connection there, until it is told to accept again.
 */
public final class LoopbackSmtp implements AutoCloseable {

    /** Where a scripted answer or a dropped connection happens. */
    public enum Stage {
        /** The reply to {@code MAIL FROM}. */
        MAIL,
        /** The reply to {@code RCPT TO}. */
        RCPT,
        /** The reply to the {@code DATA} command, in place of 354. */
        DATA,
        /** The reply after the message's final dot, in place of 250. */
        END_OF_DATA
    }

    /**
     * A message the server accepted.
     *
     * @param from       the envelope sender, as written between the angle brackets of {@code MAIL FROM}
     * @param recipients the envelope recipients, in order
     * @param data       the message after dot-unstuffing, each line ending with CRLF, without the final dot
     */
    public record Message(String from, List<String> recipients, String data) {

        public Message {
            recipients = List.copyOf(recipients);
        }

        /** The header block: every line before the first empty one, each with its CRLF. */
        public String headers() {
            int end = data.indexOf("\r\n\r\n");
            return end < 0 ? data : data.substring(0, end + 2);
        }

        /** The body: everything after the first empty line. */
        public String body() {
            int end = data.indexOf("\r\n\r\n");
            return end < 0 ? "" : data.substring(end + 4);
        }
    }

    /** What the server does at one stage: answer {@code reply}, or close the connection when it is null. */
    private record Script(Stage stage, String reply) {
    }

    private static final Pattern PATH = Pattern.compile("(?i)^(?:MAIL FROM|RCPT TO):\\s*<([^>]*)>.*$");
    private static final int READ_TIMEOUT_MILLIS = 10_000;

    private final ServerSocket server;
    private final Thread thread;
    private final List<Message> messages = new CopyOnWriteArrayList<>();
    private volatile Script script;

    private LoopbackSmtp(ServerSocket server) {
        this.server = server;
        this.thread = Thread.ofPlatform().daemon().name("loopback-smtp").start(this::serve);
    }

    /** Starts a server on {@code 127.0.0.1} and a port the system chooses. */
    public static LoopbackSmtp start() {
        try {
            return new LoopbackSmtp(new ServerSocket(0, 50, InetAddress.getLoopbackAddress()));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public int port() {
        return server.getLocalPort();
    }

    /** The messages accepted so far, in order. */
    public List<Message> messages() {
        return List.copyOf(messages);
    }

    /** From now on, answers {@code code} and {@code text} at {@code stage}, on every connection. */
    public void answer(Stage stage, int code, String text) {
        script = new Script(stage, code + " " + text);
    }

    /** From now on, closes the connection at {@code stage} instead of answering. */
    public void drop(Stage stage) {
        script = new Script(stage, null);
    }

    /** From now on, accepts every message again. */
    public void accept() {
        script = null;
    }

    @Override
    public void close() {
        try {
            server.close();
        } catch (IOException ignored) {
            // closing anyway
        }
        thread.interrupt();
    }

    private void serve() {
        while (!server.isClosed()) {
            try (Socket socket = server.accept()) {
                socket.setSoTimeout(READ_TIMEOUT_MILLIS);
                session(socket.getInputStream(), socket.getOutputStream());
            } catch (IOException e) {
                // the client went away, the script dropped it, or the server was closed: next connection
            }
        }
    }

    private void session(InputStream in, OutputStream out) throws IOException {
        reply(out, "220 127.0.0.1 loopback SMTP");
        String from = null;
        List<String> recipients = new ArrayList<>();
        String line;
        while ((line = readLine(in)) != null) {
            String command = line.substring(0, Math.min(4, line.length())).toUpperCase(Locale.ROOT);
            switch (command) {
                case "EHLO", "HELO" -> reply(out, "250 127.0.0.1");
                case "MAIL" -> {
                    if (!scripted(Stage.MAIL, out)) {
                        from = path(line);
                        recipients.clear();
                        reply(out, "250 OK");
                    }
                }
                case "RCPT" -> {
                    if (!scripted(Stage.RCPT, out)) {
                        recipients.add(path(line));
                        reply(out, "250 OK");
                    }
                }
                case "DATA" -> {
                    if (!scripted(Stage.DATA, out)) {
                        reply(out, "354 End data with <CR><LF>.<CR><LF>");
                        String data = readData(in);
                        if (!scripted(Stage.END_OF_DATA, out)) {
                            messages.add(new Message(from, recipients, data));
                            reply(out, "250 OK");
                        }
                    }
                }
                case "RSET" -> {
                    from = null;
                    recipients.clear();
                    reply(out, "250 OK");
                }
                case "NOOP" -> reply(out, "250 OK");
                case "QUIT" -> {
                    reply(out, "221 Bye");
                    return;
                }
                default -> reply(out, "502 Command not implemented");
            }
        }
    }

    /**
     * True when the script answered at {@code stage}; false when it has nothing for this stage.
     *
     * @throws IOException when the script drops the connection here, which ends the session
     */
    private boolean scripted(Stage stage, OutputStream out) throws IOException {
        Script current = script;
        if (current == null || current.stage() != stage) {
            return false;
        }
        if (current.reply() == null) {
            throw new IOException("dropped by the script");
        }
        reply(out, current.reply());
        return true;
    }

    private static String path(String line) {
        Matcher matcher = PATH.matcher(line);
        return matcher.matches() ? matcher.group(1) : "";
    }

    /** The message lines up to the final dot, unstuffed, each with its CRLF. */
    private static String readData(InputStream in) throws IOException {
        StringBuilder data = new StringBuilder();
        String line;
        while ((line = readLine(in)) != null) {
            if (line.equals(".")) {
                return data.toString();
            }
            data.append(line.startsWith(".") ? line.substring(1) : line).append("\r\n");
        }
        throw new IOException("the connection ended inside DATA");
    }

    /** One line without its CRLF, read as UTF-8; null at the end of the stream. */
    private static String readLine(InputStream in) throws IOException {
        ByteArrayOutputStream line = new ByteArrayOutputStream();
        int previous = -1;
        int b;
        while ((b = in.read()) >= 0) {
            if (previous == '\r' && b == '\n') {
                byte[] bytes = line.toByteArray();
                return new String(bytes, 0, bytes.length - 1, StandardCharsets.UTF_8);
            }
            line.write(b);
            previous = b;
        }
        return null;
    }

    private static void reply(OutputStream out, String reply) throws IOException {
        out.write((reply + "\r\n").getBytes(StandardCharsets.US_ASCII));
        out.flush();
    }
}
