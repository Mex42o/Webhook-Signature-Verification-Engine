package dev.webhook.verification;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;

@SpringBootApplication
public class WebhookVerificationApplication {

    public static void main(String[] args) {
        SpringApplication.run(WebhookVerificationApplication.class, args);
    }

    @Bean
    GitHubSignatureVerifier gitHubSignatureVerifier(@Value("${webhook.github.secret:}") String secret) {
        return new GitHubSignatureVerifier(secret);
    }
}
