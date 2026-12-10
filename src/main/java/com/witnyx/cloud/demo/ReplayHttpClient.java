package com.witnyx.cloud.demo;

import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.Authenticator;
import java.net.CookieHandler;
import java.net.ConnectException;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicLong;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;

/**
 * An {@link HttpClient} that answers from a {@link FeedSnapshot} and never touches a network (plan M9c, ruling
 * M9c-6). A request is answered when its method, URL and request-body hash are recorded; any other fails with a
 * {@link ConnectException}, which {@code FeedFetcher} reports as a network failure, and is counted and logged.
 */
public final class ReplayHttpClient extends HttpClient {

    private static final Logger LOG = LoggerFactory.getLogger(ReplayHttpClient.class);

    private record Key(String method, URI url, String requestSha256) {
    }

    private final FeedSnapshot snapshot;
    private final Map<Key, FeedSnapshot.Exchange> recorded = new HashMap<>();
    private final Set<FeedSnapshot.Exchange> answered = ConcurrentHashMap.newKeySet();
    private final AtomicLong misses = new AtomicLong();

    public ReplayHttpClient(FeedSnapshot snapshot) {
        this.snapshot = snapshot;
        for (FeedSnapshot.Exchange exchange : snapshot.exchanges()) {
            recorded.putIfAbsent(new Key(exchange.method(), exchange.url(), exchange.requestSha256()), exchange);
        }
    }

    /** How many requests had no recorded answer. */
    public long misses() {
        return misses.get();
    }

    /** The recorded exchanges that answered at least one request. */
    public Set<FeedSnapshot.Exchange> answered() {
        return Set.copyOf(answered);
    }

    @Override
    public <T> HttpResponse<T> send(HttpRequest request, HttpResponse.BodyHandler<T> handler) throws IOException {
        Key key = new Key(request.method(), request.uri(), HttpExchanges.sha256(HttpExchanges.requestBody(request)));
        FeedSnapshot.Exchange exchange = recorded.get(key);
        if (exchange == null) {
            misses.incrementAndGet();
            LOG.warn("demo: no recorded answer for {} {}", request.method(), request.uri());
            throw new ConnectException("no recorded answer");
        }
        answered.add(exchange);
        return HttpExchanges.response(request, exchange.status(), exchange.contentType(), snapshot.body(exchange),
                handler);
    }

    @Override
    public <T> CompletableFuture<HttpResponse<T>> sendAsync(HttpRequest request, HttpResponse.BodyHandler<T> handler) {
        try {
            return CompletableFuture.completedFuture(send(request, handler));
        } catch (IOException e) {
            return CompletableFuture.failedFuture(e);
        }
    }

    @Override
    public <T> CompletableFuture<HttpResponse<T>> sendAsync(HttpRequest request, HttpResponse.BodyHandler<T> handler,
                                                            HttpResponse.@Nullable PushPromiseHandler<T> pushHandler) {
        return sendAsync(request, handler);
    }

    @Override
    public Redirect followRedirects() {
        return Redirect.NEVER;
    }

    @Override
    public Optional<CookieHandler> cookieHandler() {
        return Optional.empty();
    }

    @Override
    public Optional<Duration> connectTimeout() {
        return Optional.empty();
    }

    @Override
    public Optional<ProxySelector> proxy() {
        return Optional.empty();
    }

    @Override
    public SSLContext sslContext() {
        try {
            return SSLContext.getDefault();
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException("no default SSL context", e);
        }
    }

    @Override
    public SSLParameters sslParameters() {
        return new SSLParameters();
    }

    @Override
    public Optional<Authenticator> authenticator() {
        return Optional.empty();
    }

    @Override
    public Version version() {
        return Version.HTTP_1_1;
    }

    @Override
    public Optional<Executor> executor() {
        return Optional.empty();
    }
}
