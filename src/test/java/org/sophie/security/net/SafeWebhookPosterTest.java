package org.sophie.security.net;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.SSLSocketFactory;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class SafeWebhookPosterTest {

    private HttpServer server;
    private String base;
    private final AtomicReference<String> receivedBody = new AtomicReference<>();
    private final AtomicReference<String> receivedHeader = new AtomicReference<>();

    @BeforeEach
    void start() throws Exception {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/ok", ex -> {
            receivedBody.set(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            receivedHeader.set(ex.getRequestHeaders().getFirst("X-Sofia-Event"));
            byte[] answer = "thanks".getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, answer.length);
            try (OutputStream o = ex.getResponseBody()) {
                o.write(answer);
            }
        });
        server.createContext("/big", ex -> {
            ex.getRequestBody().readAllBytes();
            ex.sendResponseHeaders(500, 0); // chunked
            try (OutputStream o = ex.getResponseBody()) {
                o.write("x".repeat(10_000).getBytes(StandardCharsets.UTF_8));
            }
        });
        server.createContext("/redirect", ex -> {
            ex.getRequestBody().readAllBytes();
            ex.getResponseHeaders().add("Location", "http://169.254.169.254/latest");
            ex.sendResponseHeaders(302, -1);
            ex.close();
        });
        server.createContext("/slow", ex -> {
            try {
                Thread.sleep(3000);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
            ex.sendResponseHeaders(200, -1);
            ex.close();
        });
        server.start();
        base = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private SafeWebhookPoster loopbackAllowed(Duration timeout) {
        return new SafeWebhookPoster(timeout, 2048, a -> true, true, (SSLSocketFactory) SSLSocketFactory.getDefault());
    }

    @Test
    void postsTheBodyAndHeadersAndReadsTheAnswer() {
        SafeWebhookPoster.Response r = loopbackAllowed(Duration.ofSeconds(5))
                .post(base + "/ok?x=1", Map.of("X-Sofia-Event", "ping", "Content-Type", "application/json"),
                        "{\"a\":1}".getBytes(StandardCharsets.UTF_8));
        assertEquals(200, r.status());
        assertTrue(r.successful());
        assertArrayEquals("thanks".getBytes(StandardCharsets.UTF_8), r.bodyExcerpt());
        assertEquals("{\"a\":1}", receivedBody.get());
        assertEquals("ping", receivedHeader.get());
    }

    @Test
    void capsTheBodyAndDecodesChunks() {
        SafeWebhookPoster.Response r = loopbackAllowed(Duration.ofSeconds(5)).post(base + "/big", Map.of(), new byte[0]);
        assertEquals(500, r.status());
        assertFalse(r.successful());
        assertEquals(2048, r.bodyExcerpt().length);
        assertEquals('x', r.bodyExcerpt()[0]);
    }

    @Test
    void neverFollowsARedirect() {
        SafeWebhookPoster.Response r = loopbackAllowed(Duration.ofSeconds(5)).post(base + "/redirect", Map.of(), new byte[0]);
        assertEquals(302, r.status());
        assertFalse(r.successful());
    }

    @Test
    void timesOut() {
        assertThrows(SafeWebhookPoster.DeliveryException.class,
                () -> loopbackAllowed(Duration.ofMillis(500)).post(base + "/slow", Map.of(), new byte[0]));
    }

    @Test
    void refusesInternalAddressesByDefault() {
        SafeWebhookPoster strict = new SafeWebhookPoster(Duration.ofSeconds(2), 2048);
        assertThrows(SafeWebhookPoster.RefusedException.class,
                () -> strict.post("https://127.0.0.1/hook", Map.of(), new byte[0]));
        assertThrows(SafeWebhookPoster.RefusedException.class,
                () -> strict.post("https://localhost/hook", Map.of(), new byte[0]));
        assertThrows(SafeWebhookPoster.RefusedException.class,
                () -> strict.post("https://10.0.0.5/hook", Map.of(), new byte[0]));
    }

    @Test
    void refusesBadUrls() {
        assertThrows(SafeWebhookPoster.RefusedException.class, () -> SafeWebhookPoster.requireWebhookUrl("http://example.com/x", false));
        assertThrows(SafeWebhookPoster.RefusedException.class, () -> SafeWebhookPoster.requireWebhookUrl("https://u:p@example.com/x", false));
        assertThrows(SafeWebhookPoster.RefusedException.class, () -> SafeWebhookPoster.requireWebhookUrl("ftp://example.com", true));
        assertThrows(SafeWebhookPoster.RefusedException.class, () -> SafeWebhookPoster.requireWebhookUrl("", false));
        SafeWebhookPoster.requireWebhookUrl("https://erp.example.uz/hooks/sofia?k=1", false);
    }

    @Test
    void refusesHeaderInjection() {
        assertThrows(IllegalArgumentException.class, () -> loopbackAllowed(Duration.ofSeconds(2))
                .post(base + "/ok", Map.of("X-Evil", "a\r\nInjected: 1"), new byte[0]));
    }

    @Test
    void publicAddressPolicy() throws Exception {
        assertFalse(PublicAddressPolicy.isPublic(InetAddress.getByName("169.254.169.254")));
        assertFalse(PublicAddressPolicy.isPublic(InetAddress.getByName("100.64.1.1")));
        assertFalse(PublicAddressPolicy.isPublic(InetAddress.getByName("::ffff:10.0.0.1")));
        assertTrue(PublicAddressPolicy.isPublic(InetAddress.getByName("8.8.8.8")));
    }
}
