package dev.webhook.verification;

import java.io.IOException;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
class GitHubWebhookController {

    private static final String SIGNATURE_HEADER = "X-Hub-Signature-256";
    private static final int MAX_BODY_BYTES = 1024 * 1024;

    private final GitHubSignatureVerifier verifier;

    GitHubWebhookController(GitHubSignatureVerifier verifier) {
        this.verifier = verifier;
    }

    @PostMapping("/webhooks/github")
    ResponseEntity<Void> verifyDelivery(HttpServletRequest request) throws IOException {
        var signatures = request.getHeaders(SIGNATURE_HEADER);
        if (!signatures.hasMoreElements()) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        String signature = signatures.nextElement();
        if (signatures.hasMoreElements()) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }

        if (request.getContentLengthLong() > MAX_BODY_BYTES) {
            return ResponseEntity.status(HttpStatus.CONTENT_TOO_LARGE).build();
        }
        byte[] payload = request.getInputStream().readNBytes(MAX_BODY_BYTES + 1);
        if (payload.length > MAX_BODY_BYTES) {
            return ResponseEntity.status(HttpStatus.CONTENT_TOO_LARGE).build();
        }

        if (!verifier.verify(payload, signature)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        return ResponseEntity.noContent().build();
    }
}
