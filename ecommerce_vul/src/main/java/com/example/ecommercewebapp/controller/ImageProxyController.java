package com.example.ecommercewebapp.controller;

import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URI;
import java.net.URL;
import java.net.URLConnection;
import java.net.UnknownHostException;
import java.util.Locale;
import java.util.Set;

@RestController
public class ImageProxyController {

    private static final int MAX_BYTES = 10_000_000;
    private static final int MAX_REDIRECTS = 3;
    private static final Set<String> ALLOWED_SCHEMES = Set.of("http", "https");
    // Optional: add trusted image hosts here if using a strict allowlist, e.g. Set.of("images.example.com")
    private static final Set<String> ALLOWED_HOSTS = Set.of();

    @GetMapping("/image-proxy")
    public ResponseEntity<byte[]> proxy(@RequestParam String url) {
        try {
            URI currentUri = parseAndValidateUri(url);
            HttpURLConnection http = openValidatedConnection(currentUri);

            int redirects = 0;
            while (isRedirect(http.getResponseCode())) {
                if (++redirects > MAX_REDIRECTS) {
                    http.disconnect();
                    return ResponseEntity.status(502)
                            .header(HttpHeaders.CONTENT_TYPE, "text/plain")
                            .body("Too many redirects".getBytes());
                }
                String location = http.getHeaderField("Location");
                http.disconnect();
                if (location == null || location.isBlank()) {
                    return ResponseEntity.status(502)
                            .header(HttpHeaders.CONTENT_TYPE, "text/plain")
                            .body("Missing redirect location".getBytes());
                }
                currentUri = parseAndValidateUri(currentUri.resolve(location).toString());
                http = openValidatedConnection(currentUri);
            }

            try {
                int status = http.getResponseCode();
                if (status < 200 || status >= 300) {
                    return ResponseEntity.status(502)
                            .header(HttpHeaders.CONTENT_TYPE, "text/plain")
                            .body(("Upstream HTTP status: " + status).getBytes());
                }

                String contentType = http.getContentType();
                MediaType mediaType = parseAndValidateImageMediaType(contentType);

                try (InputStream in = http.getInputStream()) {
                    ByteArrayOutputStream out = new ByteArrayOutputStream();
                    byte[] buf = new byte[8192];
                    int n;
                    int total = 0;
                    while ((n = in.read(buf)) != -1) {
                        total += n;
                        if (total > MAX_BYTES) {
                            return ResponseEntity.status(413)
                                    .header(HttpHeaders.CONTENT_TYPE, "text/plain")
                                    .body("Image exceeds maximum allowed size".getBytes());
                        }
                        out.write(buf, 0, n);
                    }
                    return ResponseEntity.ok().contentType(mediaType).body(out.toByteArray());
                }
            } finally {
                http.disconnect();
            }
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest()
                    .header(HttpHeaders.CONTENT_TYPE, "text/plain")
                    .body(("Invalid or blocked URL: " + e.getMessage()).getBytes());
        } catch (Exception e) {
            return ResponseEntity.status(502)
                    .header(HttpHeaders.CONTENT_TYPE, "text/plain")
                    .body("Fetch failed".getBytes());
        }
    }

    private URI parseAndValidateUri(String rawUrl) throws UnknownHostException {
        if (rawUrl == null || rawUrl.isBlank()) {
            throw new IllegalArgumentException("URL is required");
        }
        URI uri = URI.create(rawUrl.trim());
        String scheme = uri.getScheme();
        if (scheme == null || !ALLOWED_SCHEMES.contains(scheme.toLowerCase(Locale.ROOT))) {
            throw new IllegalArgumentException("Only http and https schemes are allowed");
        }
        if (uri.getUserInfo() != null) {
            throw new IllegalArgumentException("Userinfo in URL is not allowed");
        }
        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw new IllegalArgumentException("Host is missing");
        }
        String normalizedHost = host.toLowerCase(Locale.ROOT);
        if (!ALLOWED_HOSTS.isEmpty() && !ALLOWED_HOSTS.contains(normalizedHost)) {
            throw new IllegalArgumentException("Host is not in allowlist");
        }

        InetAddress[] addresses = InetAddress.getAllByName(normalizedHost);
        if (addresses.length == 0) {
            throw new IllegalArgumentException("Host could not be resolved");
        }
        for (InetAddress addr : addresses) {
            if (isBlockedAddress(addr)) {
                throw new IllegalArgumentException("Target resolves to a restricted IP address");
            }
        }
        return uri;
    }

    private boolean isBlockedAddress(InetAddress addr) {
        if (addr.isAnyLocalAddress()
                || addr.isLoopbackAddress()
                || addr.isLinkLocalAddress()
                || addr.isSiteLocalAddress()
                || addr.isMulticastAddress()) {
            return true;
        }
        byte[] bytes = addr.getAddress();
        if (bytes.length == 4) {
            int b0 = bytes[0] & 0xFF;
            int b1 = bytes[1] & 0xFF;
            // 0.0.0.0/8 (current network), 100.64.0.0/10 (CGNAT), 169.254.0.0/16 (link-local/cloud metadata), 192.0.0.0/24
            if (b0 == 0 || b0 == 10 || b0 == 127 || (b0 == 169 && b1 == 254) || (b0 == 172 && b1 >= 16 && b1 <= 31)
                    || (b0 == 192 && b1 == 168) || (b0 == 100 && b1 >= 64 && b1 <= 127)) {
                return true;
            }
        } else if (bytes.length == 16) {
            // IPv6 unique local fc00::/7 and link-local fe80::/10
            int b0 = bytes[0] & 0xFF;
            int b1 = bytes[1] & 0xFF;
            if ((b0 & 0xFE) == 0xFC || (b0 == 0xFE && (b1 & 0xC0) == 0x80)) {
                return true;
            }
        }
        return false;
    }

    private HttpURLConnection openValidatedConnection(URI uri) throws IOException {
        URL target = uri.toURL();
        URLConnection conn = target.openConnection();
        if (!(conn instanceof HttpURLConnection http)) {
            throw new IllegalArgumentException("Unsupported connection type");
        }
        http.setConnectTimeout(5000);
        http.setReadTimeout(8000);
        http.setInstanceFollowRedirects(false);
        return http;
    }

    private boolean isRedirect(int statusCode) {
        return statusCode == HttpURLConnection.HTTP_MOVED_PERM
                || statusCode == HttpURLConnection.HTTP_MOVED_TEMP
                || statusCode == HttpURLConnection.HTTP_SEE_OTHER
                || statusCode == 307
                || statusCode == 308;
    }

    private MediaType parseAndValidateImageMediaType(String contentType) {
        if (contentType == null || contentType.isBlank()) {
            throw new IllegalArgumentException("Missing Content-Type");
        }
        MediaType mediaType = MediaType.parseMediaType(contentType);
        if (!"image".equalsIgnoreCase(mediaType.getType())) {
            throw new IllegalArgumentException("Response is not an image");
        }
        return mediaType;
    }
}