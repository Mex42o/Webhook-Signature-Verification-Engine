package dev.webhook.verification;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse.BodyHandlers;
import java.security.GeneralSecurityException;
import java.time.Duration;
import java.util.HexFormat;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.boot.SpringApplication;
import org.springframework.context.ConfigurableApplicationContext;

class GitHubWebhookHttpTest {

    private static final String SECRET = "It's a Secret to Everybody";
    private static final String HEADER = "X-Hub-Signature-256";
    private static final String SIGNATURE = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";
    private static final String SAMPLE_BODY = "Hello, World!";
    private static final int BODY_LIMIT = 1_048_576;

    private static ConfigurableApplicationContext application;
    private static HttpClient client;
    private static URI endpoint;

    @BeforeAll
    static void startApplication() {
        application = SpringApplication.run(WebhookVerificationApplication.class,
                "--server.address=127.0.0.1", "--server.port=0", "--webhook.github.secret=" + SECRET);
        String port = application.getEnvironment().getRequiredProperty("local.server.port");
        endpoint = URI.create("http://127.0.0.1:" + port + "/webhooks/github");
        client = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(Duration.ofSeconds(5)).build();
    }

    @AfterAll
    static void stopApplication() {
        if (client != null) {
            client.close();
        }
        if (application != null) {
            application.close();
        }
    }

    @Test
    void acceptsThePublishedExample() throws Exception {
        assertResponse(post(BodyPublishers.ofString(SAMPLE_BODY)).header(HEADER, SIGNATURE), 204);
    }

    @Test
    void rejectsAChangedBodyAndAMissingSignature() throws Exception {
        assertResponse(post(BodyPublishers.ofString(SAMPLE_BODY + "\n")).header(HEADER, SIGNATURE), 401);
        assertResponse(post(BodyPublishers.ofString(SAMPLE_BODY)), 401);
    }

    @Test
    void rejectsDuplicateAndMalformedHeaders() throws Exception {
        assertResponse(post(BodyPublishers.ofString(SAMPLE_BODY))
                .header(HEADER, SIGNATURE).header(HEADER, SIGNATURE), 401);
        assertResponse(post(BodyPublishers.ofString(SAMPLE_BODY)).header(HEADER, "sha256=invalid"), 401);
    }

    @Test
    void preservesUnicodeAndWhitespaceInJson() throws Exception {
        String payload = "{\"message\": \"café ☕\"}\n";
        String signature = "sha256=629aa2458d84562866bf04c4873f304525976debe3e702905e53f6657ad962b2";

        assertResponse(post(BodyPublishers.ofString(payload))
                .header("Content-Type", "application/json").header(HEADER, signature), 204);
        assertResponse(post(BodyPublishers.ofString(payload.stripTrailing()))
                .header("Content-Type", "application/json").header(HEADER, signature), 401);
    }

    @Test
    void verifiesTheOriginalFormEncoding() throws Exception {
        String payload = "payload=%7B%22message%22%3A%22hello+world%22%7D";
        String signature = "sha256=ab663fe632b806e626b9aba2a9843fa6351e4c19375e05cea1f06a1e64c2167a";

        assertResponse(post(BodyPublishers.ofString(payload))
                .header("Content-Type", "application/x-www-form-urlencoded").header(HEADER, signature), 204);
    }

    @Test
    void acceptsAnExactlyOneMebibyteBody() throws Exception {
        byte[] payload = new byte[BODY_LIMIT];
        assertResponse(post(BodyPublishers.ofByteArray(payload)).header(HEADER, sign(payload)), 204);
    }

    @Test
    void rejectsOversizedBodiesWithOrWithoutContentLength() throws Exception {
        byte[] payload = new byte[BODY_LIMIT + 1];
        assertResponse(post(BodyPublishers.ofByteArray(payload)).header(HEADER, SIGNATURE), 413);
        assertResponse(post(BodyPublishers.ofInputStream(() -> new ByteArrayInputStream(payload)))
                .header(HEADER, SIGNATURE), 413);
    }

    private static HttpRequest.Builder post(HttpRequest.BodyPublisher body) {
        return HttpRequest.newBuilder(endpoint).timeout(Duration.ofSeconds(10)).POST(body);
    }

    private static void assertResponse(HttpRequest.Builder request, int expectedStatus)
            throws IOException, InterruptedException {
        var response = client.send(request.build(), BodyHandlers.ofByteArray());
        assertEquals(expectedStatus, response.statusCode());
        assertEquals(0, response.body().length);
    }

    private static String sign(byte[] payload) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(SECRET.getBytes(UTF_8), "HmacSHA256"));
        return "sha256=" + HexFormat.of().formatHex(mac.doFinal(payload));
    }
}
