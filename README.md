# Webhook Signature Verification Engine

A Java 21 and Spring Boot service that verifies GitHub webhook deliveries with HMAC-SHA-256. Send an HTTP request to `POST /webhooks/github` with GitHub's signature header and the original payload. The service independently computes the expected signature and returns `204 No Content` when the digests match.

[Quick start](#quick-start) · [HTTP API](#http-api) · [Design](#design) · [Tests](#tests) · [Connect GitHub](#connect-github)

## Technology stack

| Technology | Role |
| --- | --- |
| Java 21 | Application runtime and byte-oriented request handling |
| Spring Boot 4.2 | Spring MVC endpoint, embedded Tomcat, and environment-based configuration |
| Java Cryptography API | `Mac` and `SecretKeySpec` compute HMAC-SHA-256. `MessageDigest.isEqual` compares digests. |
| JUnit 5 | Unit tests and HTTP integration tests against the embedded server |
| Maven | Dependency management, testing, and executable JAR packaging |

## Quick start

Use JDK 21, Maven 3.6.3 or later, and curl for the examples. Run `mvn -v` to confirm Maven is using Java 21. Run the commands from the directory that contains `pom.xml`.

### 1. Start the service

The commands bind the demo to loopback and use the public secret from GitHub's verification example. [GitHub verification test vector](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries#testing-the-webhook-payload-validation)

**PowerShell**

```powershell
$env:WEBHOOK_GITHUB_SECRET = "It's a Secret to Everybody"
mvn spring-boot:run "-Dspring-boot.run.arguments=--server.address=127.0.0.1"
```

**Bash**

```bash
export WEBHOOK_GITHUB_SECRET="It's a Secret to Everybody"
mvn spring-boot:run -Dspring-boot.run.arguments=--server.address=127.0.0.1
```

### 2. Send the signed example

In a second terminal, submit exactly `Hello, World!` with no trailing newline. Expect HTTP `204` with an empty response body.

**PowerShell**

```powershell
$sig = 'sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17'
curl.exe -i http://127.0.0.1:8080/webhooks/github --header "X-Hub-Signature-256: $sig" --header "Content-Type: text/plain" --data-binary 'Hello, World!'
```

**Bash**

```bash
sig='sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17'
curl -i http://127.0.0.1:8080/webhooks/github \
  --header "X-Hub-Signature-256: $sig" \
  --header "Content-Type: text/plain" \
  --data-binary 'Hello, World!'
```

Change the body in the same command to `Hello, World?` while keeping `$sig`. The endpoint returns `401` because a one-byte change invalidates the signature. Removing the signature header also returns `401`.

## HTTP API

```http
POST /webhooks/github
X-Hub-Signature-256: sha256=<64 hexadecimal characters>
```

- Send exactly one signature header. Its `sha256=` prefix is case-sensitive. The hexadecimal digits can be uppercase or lowercase.
- The service verifies the request body as bytes. JSON whitespace, UTF-8 characters, URL encoding, and trailing newlines all contribute to the digest. An empty body can pass when its signature matches.
- The service accepts up to **1 MiB** (1,048,576 bytes) per body. It checks the declared length when available and limits the stream read to 1 MiB plus one byte, including for chunked requests. The extra byte lets the endpoint distinguish a body at the limit from one over it.

| Status | Meaning |
| --- | --- |
| `204 No Content` | The supplied signature matches the body and configured secret. |
| `401 Unauthorized` | The signature header is missing, repeated, malformed, or fails verification. |
| `413 Content Too Large` | A request with one signature header exceeds the body limit. The endpoint checks size before verifying the signature value. |

Each of these responses has an empty body.

## Design

### Components and data flow

```mermaid
flowchart TD
    GitHub["GitHub webhook sender"]
    Controller["Spring MVC controller"]
    Verifier["GitHubSignatureVerifier"]
    Config["WEBHOOK_GITHUB_SECRET"]
    Crypto["Java Cryptography API"]

    GitHub -->|"Signed POST"| Controller
    Controller -->|"Body bytes and signature"| Verifier
    Config -->|"Shared secret"| Verifier
    Verifier -->|"HMAC and digest comparison"| Crypto
```

The [controller](src/main/java/dev/webhook/verification/GitHubWebhookController.java) handles HTTP and reads from the servlet input stream. The [verifier](src/main/java/dev/webhook/verification/GitHubSignatureVerifier.java) uses only JDK APIs, so callers can pass it a `byte[]` and a header value independently of Spring. Spring binds one secret at startup in [the application class](src/main/java/dev/webhook/verification/WebhookVerificationApplication.java).

### Signature calculation

GitHub computes the HMAC using the shared secret and the body it sends. The receiver uses its copy of the secret to verify the bytes it received. [GitHub webhook signature format](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries#validating-webhook-deliveries)

```text
expectedDigest = HMAC-SHA-256(UTF-8 bytes of shared secret, original request body bytes)
suppliedDigest = hex-decode(the 64 characters after sha256=)
```

1. Validate the signature format and decode its hexadecimal digest to 32 bytes with `HexFormat`.
2. Initialize `Mac` with `HmacSHA256` and a `SecretKeySpec`, then pass the unmodified byte array to `Mac.doFinal`. Each call creates its own `Mac` so concurrent requests use independent cryptographic state.
3. Compare the expected and supplied digests with `MessageDigest.isEqual`. Both digests are 32 bytes, and the comparison examines all bytes of the expected digest. [Java 21 Mac API](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/javax/crypto/Mac.html), [Java 21 MessageDigest API](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/security/MessageDigest.html#isEqual(byte%5B%5D,byte%5B%5D))

### Request decisions

```mermaid
flowchart TD
    Request(["POST /webhooks/github"]) --> Header{"Exactly one signature header?"}
    Header -->|No| Missing(["401 Unauthorized"])
    Header -->|Yes| Size{"Declared or observed body over 1 MiB?"}
    Size -->|Yes| Oversized(["413 Content Too Large"])
    Size -->|No| Match{"Valid format and matching digest?"}
    Match -->|No| Invalid(["401 Unauthorized"])
    Match -->|Yes| Accepted(["204 No Content"])
```

## Configuration

| Environment variable | Default | Purpose |
| --- | --- | --- |
| `WEBHOOK_GITHUB_SECRET` | Required | The shared secret configured in GitHub. The application refuses to start if it is absent or blank. |
| `SERVER_PORT` | `8080` | Port used by the embedded HTTP server. |
| `SERVER_ADDRESS` | Container default | Listener address. The quick start passes `127.0.0.1` explicitly. |

Build and run the executable JAR with the secret set in the launching environment.

```bash
mvn clean verify
java -jar target/webhook-signature-verification-engine-0.1.0-SNAPSHOT.jar --server.address=127.0.0.1
```

## Tests

```bash
mvn test
```

The suite runs without a GitHub account or a configured environment secret. The HTTP tests use an ephemeral port on loopback and supply the public fixture secret to the application.

| Test suite | Coverage |
| --- | --- |
| [GitHubSignatureVerifierTest](src/test/java/dev/webhook/verification/GitHubSignatureVerifierTest.java) | GitHub's published test vector, uppercase hex, incorrect secrets, altered digests, an empty payload, malformed signatures, and invalid secret configuration. |
| [GitHubWebhookHttpTest](src/test/java/dev/webhook/verification/GitHubWebhookHttpTest.java) | Successful delivery, changed body bytes, missing and duplicate headers, malformed signatures, UTF-8 JSON and form data, and the body-size boundary with fixed-length and chunked requests. |

Maven writes XML and text reports to `target/surefire-reports/`.

## Connect GitHub

1. Run the service behind a publicly reachable HTTPS endpoint. Supply a high-entropy secret through `WEBHOOK_GITHUB_SECRET` and preserve the request body and signature header through the proxy.
2. In the GitHub repository, open **Settings → Webhooks → Add webhook**. Set the payload URL to `https://your-host.example/webhooks/github`, select `application/json`, and enter the same value in **Secret**.
3. Select the events you need. Open the webhook's **Recent Deliveries** tab and check that GitHub's ping received HTTP `204`. [Creating webhooks](https://docs.github.com/en/webhooks/using-webhooks/creating-webhooks), [Viewing webhook deliveries](https://docs.github.com/en/webhooks/testing-and-troubleshooting-webhooks/viewing-webhook-deliveries)

### Verification scope

The HMAC covers the body. A valid signature can be replayed, and HTTP headers such as `X-GitHub-Delivery` and `X-GitHub-Event` sit outside the signed data. The example service verifies requests and returns a status. An application that adds event processing should make side effects idempotent and account for GitHub redeliveries, which reuse the delivery ID. [GitHub webhook best practices](https://docs.github.com/en/webhooks/using-webhooks/best-practices-for-using-webhooks)

### Troubleshooting

| Symptom | Check |
| --- | --- |
| Startup fails with a secret error | Set `WEBHOOK_GITHUB_SECRET` in the terminal or runtime that starts Java. |
| A GitHub delivery returns `401` | Confirm the secrets match exactly and the request has one `X-Hub-Signature-256` header. Check for body transformations at proxies or middleware. |
| The local example returns `401` | Use the public test secret and the exact sample bytes. For files, `--data-binary @filename` preserves trailing newlines and other bytes. |
| A delivery returns `413` | Check the body's size against the application's 1 MiB limit and any limits applied by the proxy. |
