# Webhook Signature Verification Engine

A Java 21 and Spring Boot service that verifies GitHub webhook deliveries with HMAC-SHA-256. Send an HTTP request to `POST /webhooks/github` with GitHub's signature header and the original payload. The service independently computes the expected signature and returns `204 No Content` when the digests match.

## Technology stack

| Technology | Role |
| --- | --- |
| Java 21 | Application runtime and byte-oriented request handling |
