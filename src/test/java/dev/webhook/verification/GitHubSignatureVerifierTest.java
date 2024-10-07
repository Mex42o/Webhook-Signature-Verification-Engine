package dev.webhook.verification;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Locale;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

class GitHubSignatureVerifierTest {

    private static final String SECRET = "It's a Secret to Everybody";
    private static final byte[] PAYLOAD = "Hello, World!".getBytes(UTF_8);
    private static final String DIGEST = "757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";
    private static final String SIGNATURE = "sha256=" + DIGEST;

    private final GitHubSignatureVerifier verifier = new GitHubSignatureVerifier(SECRET);

    @Test
    void verifiesGitHubsPublishedTestVector() {
        assertTrue(verifier.verify(PAYLOAD, SIGNATURE));
    }

    @Test
    void acceptsUppercaseHexadecimalDigits() {
        assertTrue(verifier.verify(PAYLOAD, "sha256=" + DIGEST.toUpperCase(Locale.ROOT)));
    }

    @Test
    void rejectsTheSameBodyWithTheWrongSecret() {
        var otherVerifier = new GitHubSignatureVerifier("another-secret");
        assertFalse(otherVerifier.verify(PAYLOAD, SIGNATURE));
    }

    @Test
    void rejectsAnOtherwiseValidDigestWithOneDigitChanged() {
        assertFalse(verifier.verify(PAYLOAD, SIGNATURE.substring(0, SIGNATURE.length() - 1) + "0"));
    }

    @Test
    void verifiesAnEmptyBodyWhenItsSignatureMatches() {
        String signature = "sha256=66a0c074deaa0f489ead6537e0d32f9a344b90bbeda705b6ed45ecd3b413fb40";
        assertTrue(verifier.verify(new byte[0], signature));
    }

    @ParameterizedTest
    @NullAndEmptySource
    @MethodSource("invalidSignatures")
    void rejectsMalformedSignatures(String signature) {
        assertFalse(verifier.verify(PAYLOAD, signature));
    }

    private static Stream<String> invalidSignatures() {
        return Stream.of(
                DIGEST,
                "sha512=" + DIGEST,
                "sha256=" + DIGEST.substring(1),
                SIGNATURE + "0",
                "sha256=z" + DIGEST.substring(1),
                SIGNATURE + " ",
                SIGNATURE + "," + SIGNATURE);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {" ", "\t\n"})
    void refusesToInitializeWithAMissingOrBlankSecret(String secret) {
        assertThrows(IllegalArgumentException.class, () -> new GitHubSignatureVerifier(secret));
    }
}
