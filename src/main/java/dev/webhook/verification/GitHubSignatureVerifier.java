package dev.webhook.verification;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Objects;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public final class GitHubSignatureVerifier {

    private static final String ALGORITHM = "HmacSHA256";
    private static final String PREFIX = "sha256=";
    private static final int HEX_DIGEST_LENGTH = 64;
    private static final HexFormat HEX = HexFormat.of();

    private final SecretKeySpec key;

    public GitHubSignatureVerifier(String secret) {
        if (secret == null || secret.isBlank()) {
            throw new IllegalArgumentException("Set WEBHOOK_GITHUB_SECRET to a non-blank webhook secret");
        }
        key = new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), ALGORITHM);
    }

    public boolean verify(byte[] payload, String signatureHeader) {
        Objects.requireNonNull(payload, "payload");
        if (signatureHeader == null
                || signatureHeader.length() != PREFIX.length() + HEX_DIGEST_LENGTH
                || !signatureHeader.startsWith(PREFIX)) {
            return false;
        }

        byte[] suppliedDigest;
        try {
            suppliedDigest = HEX.parseHex(signatureHeader, PREFIX.length(), signatureHeader.length());
        } catch (IllegalArgumentException invalidHex) {
            return false;
        }

        try {
            Mac mac = Mac.getInstance(ALGORITHM);
            mac.init(key);
            return MessageDigest.isEqual(mac.doFinal(payload), suppliedDigest);
        } catch (GeneralSecurityException cryptoFailure) {
            throw new IllegalStateException("Unable to compute webhook HMAC", cryptoFailure);
        }
    }
}
