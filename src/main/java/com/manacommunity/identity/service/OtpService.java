package com.manacommunity.identity.service;

import com.manacommunity.common.event.DomainEventMessage;
import com.manacommunity.common.exception.ManaCommunityException;
import com.manacommunity.common.notification.NotificationClient;
import com.manacommunity.identity.config.RegistrationSecurityProperties;
import com.manacommunity.identity.dto.otp.OtpResponse;
import com.manacommunity.identity.model.EmailOtp;
import com.manacommunity.identity.repository.EmailOtpRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.Map;

/**
 * Email one-time-passcode service decoupled from direct SMTP mechanics:
 * OTP generation, rate-limiting, hashing, and attempt verification happen in
 * {@code mana-identity-service}, while email/SMS delivery is delegated to
 * {@code mana-notification-service} via {@link NotificationClient}.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class OtpService {

    private static final SecureRandom RANDOM = new SecureRandom();

    private final RegistrationSecurityProperties props;
    private final EmailOtpRepository otpRepo;
    private final PasswordEncoder passwordEncoder;

    @Autowired(required = false)
    private NotificationClient notificationClient;

    public void setNotificationClient(NotificationClient notificationClient) {
        this.notificationClient = notificationClient;
    }

    @Transactional
    public OtpResponse send(String rawEmail, String name) {
        RegistrationSecurityProperties.Otp cfg = props.getOtp();
        String email = normalize(rawEmail);

        long recent = otpRepo.countByEmailAndCreatedAtAfter(email, LocalDateTime.now().minusHours(1));
        if (recent >= cfg.getMaxSendsPerHour()) {
            throw new ManaCommunityException(
                    "Too many codes requested. Please try again later.",
                    HttpStatus.TOO_MANY_REQUESTS, "OTP_RATE_LIMITED");
        }

        String code = generateCode(cfg.getLength());
        EmailOtp otp = EmailOtp.builder()
                .email(email)
                .codeHash(passwordEncoder.encode(code))
                .expiresAt(LocalDateTime.now().plusMinutes(cfg.getTtlMinutes()))
                .attempts(0)
                .consumed(false)
                .verified(false)
                .build();
        otpRepo.save(otp);

        dispatchOtpEvent(email, name, code, cfg.getTtlMinutes());
        return OtpResponse.sent();
    }

    @Transactional
    public OtpResponse verify(String rawEmail, String code) {
        RegistrationSecurityProperties.Otp cfg = props.getOtp();
        String email = normalize(rawEmail);

        EmailOtp otp = otpRepo.findFirstByEmailAndConsumedFalseOrderByCreatedAtDesc(email).orElse(null);
        if (otp == null) {
            return OtpResponse.failure("No active code. Please request a new one.");
        }
        if (otp.getExpiresAt().isBefore(LocalDateTime.now())) {
            otp.setConsumed(true);
            otpRepo.save(otp);
            return OtpResponse.failure("Your code has expired. Please request a new one.");
        }
        if (otp.getAttempts() >= cfg.getMaxVerifyAttempts()) {
            otp.setConsumed(true);
            otpRepo.save(otp);
            return OtpResponse.failure("Too many incorrect attempts. Please request a new code.");
        }

        if (passwordEncoder.matches(code == null ? "" : code.trim(), otp.getCodeHash())) {
            otp.setVerified(true);
            otp.setVerifiedAt(LocalDateTime.now());
            otp.setConsumed(true);
            otpRepo.save(otp);
            return OtpResponse.ok();
        }

        otp.setAttempts(otp.getAttempts() + 1);
        boolean exhausted = otp.getAttempts() >= cfg.getMaxVerifyAttempts();
        if (exhausted) {
            otp.setConsumed(true);
        }
        otpRepo.save(otp);
        return OtpResponse.failure(exhausted
                ? "Incorrect code. You've run out of attempts — please request a new code."
                : "Incorrect code. Please try again.");
    }

    public void assertEmailVerified(String rawEmail) {
        RegistrationSecurityProperties.Otp cfg = props.getOtp();
        if (!cfg.isEnabled()) {
            return;
        }
        String email = normalize(rawEmail);
        LocalDateTime since = LocalDateTime.now().minusMinutes(cfg.getVerifiedWindowMinutes());
        if (!otpRepo.existsByEmailAndVerifiedTrueAndVerifiedAtAfter(email, since)) {
            throw new ManaCommunityException(
                    "Please verify your email before registering.",
                    HttpStatus.BAD_REQUEST, "EMAIL_NOT_VERIFIED");
        }
    }

    private void dispatchOtpEvent(String email, String name, String code, int ttlMinutes) {
        if (notificationClient == null) {
            log.debug("NotificationClient not configured; OTP event skipped for {}", maskEmail(email));
            return;
        }
        try {
            DomainEventMessage event = DomainEventMessage.create(
                    "AUTH_OTP_REQUESTED",
                    null,
                    null,
                    "EMAIL_OTP",
                    maskEmail(email),
                    "Your Mana verification code",
                    "Use verification code " + code + " within " + ttlMinutes + " minutes.",
                    "mana-identity-service"
            );
            event.setPriority("HIGH");
            event.setMetadata(Map.of(
                    "email", email,
                    "recipientName", name != null ? name : "",
                    "otpCode", code,
                    "expiryMinutes", ttlMinutes
            ));
            notificationClient.publishDomainEvent(event);
        } catch (Exception ex) {
            log.error("Failed to publish AUTH_OTP_REQUESTED for {}: {}", maskEmail(email), ex.getMessage());
        }
    }

    private static String generateCode(int length) {
        int digits = Math.max(4, Math.min(length, 9));
        int bound = (int) Math.pow(10, digits);
        int min = (int) Math.pow(10, digits - 1);
        return String.valueOf(min + RANDOM.nextInt(bound - min));
    }

    private static String normalize(String email) {
        return email == null ? "" : email.trim().toLowerCase();
    }

    private static String maskEmail(String email) {
        int at = email.indexOf('@');
        if (at <= 1) return "***";
        return email.charAt(0) + "***" + email.substring(at);
    }
}
