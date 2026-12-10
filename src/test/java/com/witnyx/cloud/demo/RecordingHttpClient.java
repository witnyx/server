package com.witnyx.cloud.demo;

import java.io.IOException;
import java.net.Authenticator;
import java.net.CookieHandler;
import java.net.ProxySelector;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executor;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;

/**
 * Sends through a real client and keeps each answer whole, for Task 6's recording run (plan M9c, ruling M9c-6). The
 * caller gets the answer back as bytes through {@link HttpExchanges#response}, as the replay will give it.
 */
final class RecordingHttpClient extends HttpClient {

    private final HttpClient real;
    private record Key(String method, java.net.URI url, String requestSha256) {
    }

    /** The first answer to each request; a repeated request is sent again but not recorded again. */
    private final Map<Key, Map.Entry<FeedSnapshot.Exchange, byte[]>> recorded = new ConcurrentHashMap<>();

    RecordingHttpClient(HttpClient real) {
        this.real = real;
    }

    /** Every answer seen so far, by its exchange. */
    Map<FeedSnapshot.Exchange, byte[]> recorded() {
        Map<FeedSnapshot.Exchange, byte[]> answers = new java.util.HashMap<>();
        recorded.values().forEach(entry -> answers.put(entry.getKey(), entry.getValue()));
        return answers;
    }

    @Override
    public <T> HttpResponse<T> send(HttpRequest request, HttpResponse.BodyHandler<T> handler)
            throws IOException, InterruptedException {
        byte[] requestBody = HttpExchanges.requestBody(request);
        HttpResponse<byte[]> answer = real.send(request, HttpResponse.BodyHandlers.ofByteArray());
        String contentType = answer.headers().firstValue("Content-Type").orElse(null);
        byte[] body = answer.body();
        String requestSha256 = HttpExchanges.sha256(requestBody);
        recorded.putIfAbsent(new Key(request.method(), request.uri(), requestSha256), Map.entry(
                new FeedSnapshot.Exchange(request.method(), request.uri(), requestSha256, answer.statusCode(),
                        contentType, HttpExchanges.sha256(body), body.length), body));
        return HttpExchanges.response(request, answer.statusCode(), contentType, body, handler);
    }

    @Override
    public <T> CompletableFuture<HttpResponse<T>> sendAsync(HttpRequest request, HttpResponse.BodyHandler<T> handler) {
        try {
            return CompletableFuture.completedFuture(send(request, handler));
        } catch (IOException e) {
            return CompletableFuture.failedFuture(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return CompletableFuture.failedFuture(e);
        }
    }

    @Override
    public <T> CompletableFuture<HttpResponse<T>> sendAsync(HttpRequest request, HttpResponse.BodyHandler<T> handler,
                                                            HttpResponse.PushPromiseHandler<T> pushHandler) {
        return sendAsync(request, handler);
    }

    @Override
    public Redirect followRedirects() {
        return real.followRedirects();
    }

    @Override
    public Optional<CookieHandler> cookieHandler() {
        return real.cookieHandler();
    }

    @Override
    public Optional<Duration> connectTimeout() {
        return real.connectTimeout();
    }

    @Override
    public Optional<ProxySelector> proxy() {
        return real.proxy();
    }

    @Override
    public SSLContext sslContext() {
        return real.sslContext();
    }

    @Override
    public SSLParameters sslParameters() {
        return real.sslParameters();
    }

    @Override
    public Optional<Authenticator> authenticator() {
        return real.authenticator();
    }

    @Override
    public Version version() {
        return real.version();
    }

    @Override
    public Optional<Executor> executor() {
        return real.executor();
    }
}
