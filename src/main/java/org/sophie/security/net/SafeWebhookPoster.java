package org.sophie.security.net;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Predicate;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * An SSRF-guarded HTTP POST to a customer-supplied URL, for outgoing webhooks (claude/integrations-design-brief.md
 * §4).
 *
 * <ul>
 *   <li>The host is resolved once and EVERY address must pass the address rule ({@link PublicAddressPolicy} by
 *       default); otherwise {@link RefusedException} and nothing is sent.</li>
 *   <li>The connection goes to the address that was checked — a socket to that IP, not a second DNS lookup — so DNS
 *       rebinding can't swap in an internal address between check and connect. TLS still verifies the certificate
 *       against the URL's host name (SNI + endpoint identification), so pinning the IP costs no security.</li>
 *   <li>Redirects are never followed: a 3xx is just the answer.</li>
 *   <li>One deadline for connect, TLS, request and response; at most {@code maxBodyBytes} of the response body is
 *       read and the connection is then closed.</li>
 * </ul>
 * HTTP/1.1, {@code Connection: close}, one request per connection. Thread-safe; one instance can be shared.
 */
public class SafeWebhookPoster {

    /** The URL or its address may not be called; nothing was sent. */
    public static class RefusedException extends RuntimeException {
        public RefusedException(String message) {
            super(message);
        }
    }

    /** The call was attempted and failed without an HTTP answer (unknown host, refused, TLS, timeout). */
    public static class DeliveryException extends RuntimeException {
        public DeliveryException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    /** An HTTP answer: status, the first bytes of its body, and how long the whole exchange took. */
    public record Response(int status, byte[] bodyExcerpt, long durationMillis) {
        public boolean successful() {
            return status >= 200 && status < 300;
        }
    }

    private static final int MAX_HEADER_BYTES = 64 * 1024;

    private final Duration timeout;
    private final int maxBodyBytes;
    private final Predicate<InetAddress> addressAllowed;
    private final boolean allowPlainHttp;
    private final SSLSocketFactory sslSocketFactory;

    /** Public addresses only, https only. */
    public SafeWebhookPoster(Duration timeout, int maxBodyBytes) {
        this(timeout, maxBodyBytes, PublicAddressPolicy::isPublic, false, (SSLSocketFactory) SSLSocketFactory.getDefault());
    }

    /**
     * {@code addressAllowed} replaces the public-address rule (on-prem "allow internal addresses" passes
     * {@code a -> true}); {@code allowPlainHttp} permits http:// (on-prem and tests only).
     */
    public SafeWebhookPoster(Duration timeout, int maxBodyBytes, Predicate<InetAddress> addressAllowed,
            boolean allowPlainHttp, SSLSocketFactory sslSocketFactory) {
        this.timeout = timeout;
        this.maxBodyBytes = maxBodyBytes;
        this.addressAllowed = addressAllowed;
        this.allowPlainHttp = allowPlainHttp;
        this.sslSocketFactory = sslSocketFactory;
    }

    /** Checks the URL's shape (scheme, host, no userinfo or fragment) without resolving anything. */
    public static URI requireWebhookUrl(String raw, boolean allowPlainHttp) {
        if (raw == null || raw.isBlank()) {
            throw new RefusedException("A URL is required");
        }
        if (raw.trim().length() > 2000) {
            throw new RefusedException("The URL is longer than 2000 characters");
        }
        URI uri;
        try {
            uri = new URI(raw.trim());
        } catch (URISyntaxException e) {
            throw new RefusedException("Not a valid URL: " + raw.trim());
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!scheme.equals("https") && !(allowPlainHttp && scheme.equals("http"))) {
            throw new RefusedException(allowPlainHttp ? "Only http and https URLs can receive webhooks"
                    : "Webhook URLs must use https");
        }
        if (uri.getHost() == null || uri.getHost().isBlank()) {
            throw new RefusedException("The URL has no host");
        }
        if (uri.getRawUserInfo() != null) {
            throw new RefusedException("URLs with a user name or password are not allowed");
        }
        if (uri.getRawFragment() != null) {
            throw new RefusedException("URLs with a #fragment are not allowed");
        }
        return uri;
    }

    /** Resolves the host and checks every address; returns the one to connect to. */
    public InetAddress requireAllowedAddress(URI uri) {
        InetAddress[] addresses;
        try {
            addresses = InetAddress.getAllByName(uri.getHost());
        } catch (UnknownHostException e) {
            throw new DeliveryException("Unknown host: " + uri.getHost(), e);
        }
        for (InetAddress address : addresses) {
            if (!addressAllowed.test(address)) {
                throw new RefusedException("The address of " + uri.getHost()
                        + " is not on the public internet; webhooks can't be sent there");
            }
        }
        return addresses[0];
    }

    /** POSTs {@code body} with {@code headers} (Host, Content-Length and Connection are set here). */
    public Response post(String rawUrl, Map<String, String> headers, byte[] body) {
        URI uri = requireWebhookUrl(rawUrl, allowPlainHttp);
        long start = System.nanoTime();
        long deadline = start + timeout.toNanos();
        InetAddress address = requireAllowedAddress(uri);
        boolean https = "https".equalsIgnoreCase(uri.getScheme());
        int port = uri.getPort() > 0 ? uri.getPort() : https ? 443 : 80;
        try (Socket socket = connect(uri, address, port, https, deadline)) {
            OutputStream out = socket.getOutputStream();
            out.write(requestHead(uri, port, https, headers, body.length).getBytes(StandardCharsets.ISO_8859_1));
            out.write(body);
            out.flush();
            InputStream in = socket.getInputStream();
            socket.setSoTimeout(remainingMillis(deadline));
            Head head = readHead(in, socket, deadline);
            byte[] excerpt = readBody(in, socket, head, deadline);
            return new Response(head.status, excerpt, (System.nanoTime() - start) / 1_000_000);
        } catch (SocketTimeoutException e) {
            throw new DeliveryException("Timed out after " + timeout.toSeconds() + " s", e);
        } catch (IOException e) {
            throw new DeliveryException(describe(e), e);
        }
    }

    private Socket connect(URI uri, InetAddress address, int port, boolean https, long deadline) throws IOException {
        Socket plain = new Socket();
        try {
            plain.connect(new InetSocketAddress(address, port), remainingMillis(deadline));
            plain.setSoTimeout(remainingMillis(deadline));
            if (!https) {
                return plain;
            }
            SSLSocket ssl = (SSLSocket) sslSocketFactory.createSocket(plain, uri.getHost(), port, true);
            SSLParameters params = ssl.getSSLParameters();
            params.setEndpointIdentificationAlgorithm("HTTPS");
            if (!isIpLiteral(uri.getHost())) {
                params.setServerNames(List.of(new SNIHostName(uri.getHost())));
            }
            ssl.setSSLParameters(params);
            ssl.setSoTimeout(remainingMillis(deadline));
            ssl.startHandshake();
            return ssl;
        } catch (IOException | RuntimeException e) {
            plain.close();
            throw e;
        }
    }

    private static String requestHead(URI uri, int port, boolean https, Map<String, String> headers, int length) {
        String path = uri.getRawPath() == null || uri.getRawPath().isEmpty() ? "/" : uri.getRawPath();
        if (uri.getRawQuery() != null) {
            path += "?" + uri.getRawQuery();
        }
        boolean defaultPort = port == (https ? 443 : 80);
        String host = uri.getHost().contains(":") && !uri.getHost().startsWith("[") ? "[" + uri.getHost() + "]" : uri.getHost();
        StringBuilder sb = new StringBuilder();
        sb.append("POST ").append(path).append(" HTTP/1.1\r\n");
        sb.append("Host: ").append(host).append(defaultPort ? "" : ":" + port).append("\r\n");
        for (Map.Entry<String, String> h : headers.entrySet()) {
            String name = h.getKey();
            if (name.equalsIgnoreCase("host") || name.equalsIgnoreCase("content-length")
                    || name.equalsIgnoreCase("connection") || name.equalsIgnoreCase("transfer-encoding")) {
                continue;
            }
            requireHeaderSafe(name);
            requireHeaderSafe(h.getValue());
            sb.append(name).append(": ").append(h.getValue()).append("\r\n");
        }
        sb.append("Content-Length: ").append(length).append("\r\n");
        sb.append("Connection: close\r\n\r\n");
        return sb.toString();
    }

    private static void requireHeaderSafe(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\r' || c == '\n' || c > 0x7e) {
                throw new IllegalArgumentException("Header contains a character that can't be sent");
            }
        }
    }

    private record Head(int status, long contentLength, boolean chunked) {}

    private static Head readHead(InputStream in, Socket socket, long deadline) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        int last4 = 0;
        while (true) {
            socket.setSoTimeout(remainingMillis(deadline));
            int b = in.read();
            if (b < 0) {
                throw new IOException("The server closed the connection before answering");
            }
            buf.write(b);
            if (buf.size() > MAX_HEADER_BYTES) {
                throw new IOException("The response headers are too large");
            }
            last4 = (last4 << 8) | b;
            if (last4 == 0x0d0a0d0a) {
                break;
            }
        }
        String[] lines = buf.toString(StandardCharsets.ISO_8859_1).split("\r\n");
        String[] statusLine = lines[0].split(" ", 3);
        if (statusLine.length < 2 || !statusLine[0].startsWith("HTTP/")) {
            throw new IOException("Not an HTTP response");
        }
        int status;
        try {
            status = Integer.parseInt(statusLine[1].trim());
        } catch (NumberFormatException e) {
            throw new IOException("Not an HTTP response");
        }
        long length = -1;
        boolean chunked = false;
        for (int i = 1; i < lines.length; i++) {
            int colon = lines[i].indexOf(':');
            if (colon <= 0) {
                continue;
            }
            String name = lines[i].substring(0, colon).trim().toLowerCase(Locale.ROOT);
            String value = lines[i].substring(colon + 1).trim();
            if (name.equals("content-length")) {
                try {
                    length = Long.parseLong(value);
                } catch (NumberFormatException ignored) {
                    // read to the cap or the end instead
                }
            } else if (name.equals("transfer-encoding") && value.toLowerCase(Locale.ROOT).contains("chunked")) {
                chunked = true;
            }
        }
        return new Head(status, length, chunked);
    }

    /** At most {@code maxBodyBytes}; chunked bodies are de-chunked; a body cut short just ends the excerpt. */
    private byte[] readBody(InputStream in, Socket socket, Head head, long deadline) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try {
            if (head.chunked) {
                while (out.size() < maxBodyBytes) {
                    socket.setSoTimeout(remainingMillis(deadline));
                    String sizeLine = readLine(in);
                    int semi = sizeLine.indexOf(';');
                    int size = Integer.parseInt((semi >= 0 ? sizeLine.substring(0, semi) : sizeLine).trim(), 16);
                    if (size == 0) {
                        break;
                    }
                    copy(in, out, socket, Math.min(size, maxBodyBytes - out.size()), deadline);
                    if (out.size() >= maxBodyBytes) {
                        break;
                    }
                    readLine(in);
                }
            } else {
                long want = head.contentLength >= 0 ? Math.min(head.contentLength, maxBodyBytes) : maxBodyBytes;
                copy(in, out, socket, (int) want, deadline);
            }
        } catch (SocketTimeoutException | NumberFormatException e) {
            // the status already arrived: a slow or odd body only shortens the excerpt
        }
        return out.toByteArray();
    }

    private static void copy(InputStream in, ByteArrayOutputStream out, Socket socket, int max, long deadline)
            throws IOException {
        byte[] buf = new byte[4096];
        int left = max;
        while (left > 0) {
            socket.setSoTimeout(remainingMillis(deadline));
            int n = in.read(buf, 0, Math.min(buf.length, left));
            if (n < 0) {
                return;
            }
            out.write(buf, 0, n);
            left -= n;
        }
    }

    private static String readLine(InputStream in) throws IOException {
        StringBuilder sb = new StringBuilder();
        int b;
        while ((b = in.read()) >= 0 && b != '\n') {
            if (b != '\r') {
                sb.append((char) b);
            }
            if (sb.length() > 1024) {
                throw new IOException("Malformed chunked body");
            }
        }
        return sb.toString();
    }

    private static int remainingMillis(long deadline) throws SocketTimeoutException {
        long ms = (deadline - System.nanoTime()) / 1_000_000;
        if (ms <= 0) {
            throw new SocketTimeoutException("deadline passed");
        }
        return (int) Math.min(ms, Integer.MAX_VALUE);
    }

    private static boolean isIpLiteral(String host) {
        return host.contains(":") || host.chars().allMatch(c -> c == '.' || (c >= '0' && c <= '9'));
    }

    private static String describe(IOException e) {
        String m = e.getMessage();
        String kind = e.getClass().getSimpleName();
        if (e instanceof java.net.ConnectException) {
            return "Connection refused";
        }
        if (e instanceof javax.net.ssl.SSLException) {
            return "TLS failed: " + (m == null ? kind : m);
        }
        return m == null ? kind : m;
    }
}
