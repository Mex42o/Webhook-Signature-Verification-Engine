# Webhook Signature Verification Engine

A Java 21 and Spring Boot service that verifies GitHub webhook deliveries with HMAC-SHA-256. Send an HTTP request to `POST /webhooks/github` with GitHub's signature header and the original payload. The service independently computes the expected signature and returns `204 No Content` when the digests match.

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

## HTTP API

```http
POST /webhooks/github
X-Hub-Signature-256: sha256=<64 hexadecimal characters>
```

- Send exactly one signature header. Its `sha256=` prefix is case-sensitive. The hexadecimal digits can be uppercase or lowercase.
- The service verifies the request body as bytes. JSON whitespace, UTF-8 characters, URL encoding, and trailing newlines all contribute to the digest. An empty body can pass when its signature matches.
