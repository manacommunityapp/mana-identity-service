package com.manacommunity.identity.user.service.impl;

import com.manacommunity.common.enums.AuditAction;
import com.manacommunity.common.enums.AuditModule;
import com.manacommunity.common.exception.*;
import com.manacommunity.common.model.Community;
import com.manacommunity.common.model.CommunityModule;
import com.manacommunity.common.model.Role;
import com.manacommunity.common.security.AuditLogService;
import com.manacommunity.common.security.AuditService;
import com.manacommunity.common.security.JwtTokenProvider;
import com.manacommunity.common.user.model.AppUser;
import com.manacommunity.common.user.repository.AppUserRepository;
import com.manacommunity.common.validation.PasswordPolicy;
import com.manacommunity.identity.dto.otp.OtpResponse;
import com.manacommunity.identity.exception.InvalidInviteCodeException;
import com.manacommunity.identity.repository.CommunityModuleRepository;
import com.manacommunity.identity.repository.CommunityRepository;
import com.manacommunity.identity.repository.RoleRepository;
import com.manacommunity.identity.service.FieldEncryptionService;
import com.manacommunity.identity.service.OtpService;
import com.manacommunity.identity.service.RsaLoginKeyService;
import com.manacommunity.identity.user.dto.*;
import com.manacommunity.identity.user.security.SessionService;
import com.manacommunity.identity.user.service.AuthService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Set;

import static com.manacommunity.common.constants.PermissionConstants.*;

@Service
public class AuthServiceImpl implements AuthService {

    // ── Brute-force lockout policy ────────────────────────────────────────
    private static final int MAX_ATTEMPTS_USER = 5;
    private static final int MAX_ATTEMPTS_ADMIN = 3;
    private static final Duration LOCK_DURATION = Duration.ofMinutes(15);
    private static final Set<String> ADMIN_ROLES = Set.of(ROLE_ADMIN, ROLE_SUPER_ADMIN, ROLE_COMMUNITY_ADMIN);

    @Autowired
    private AppUserRepository userRepository;
    @Autowired
    private CommunityRepository communityRepository;
    @Autowired
    private RoleRepository roleRepository;
    @Autowired
    private PasswordEncoder passwordEncoder;
    @Autowired
    private JwtTokenProvider jwtTokenProvider;
    @Autowired
    private AuditLogService auditLog;
    @Autowired
    private com.manacommunity.common.security.AuditService auditService;
    @Autowired
    private com.manacommunity.identity.user.security.SessionService sessionService;
    @Autowired
    private FieldEncryptionService fieldEncryptionService;
    @Autowired
    private CommunityModuleRepository communityModuleRepository;
    @Autowired(required = false)
    private RsaLoginKeyService rsaLoginKeyService;
    @Autowired(required = false)
    private OtpService otpService;

    @Override
    @Transactional
    public AuthResponse registerUser(RegisterRequest request) {

        // 1. Verify Community Invite Code when supplied (omit for standalone personal users)
        final Community community = (request.getInviteCode() != null && !request.getInviteCode().isBlank())
                ? communityRepository.findByInviteCode(request.getInviteCode().trim())
                        .orElseThrow(() -> new InvalidInviteCodeException(request.getInviteCode().trim()))
                : null;

        // 2. Duplicate email / phone check (both are UNIQUE in DB)
        if (userRepository.existsByEmail(request.getEmail()))
            throw new DuplicateResourceException("User", "email", request.getEmail());

        if (userRepository.existsByPhone(request.getPhone()))
            throw new DuplicateResourceException("User", "phone", request.getPhone());

        // 2b. Enforce password strength before hashing — also reject passwords
        // derived from the user's own data (email, name, phone, community).
        // Arrays.asList permits nulls; the evaluator skips null/blank tokens.
        PasswordPolicy.validate(request.getPassword(), java.util.Arrays.asList(
                request.getEmail(),
                request.getFullName(),
                request.getPhone(),
                community != null ? community.getName() : null
        ));

        // 3. Mock Aadhaar masking
        String maskedAadhar = maskAadharNumber(request.getAadharNumber());

        // 4. Build and save AppUser
        AppUser user = new AppUser();
        user.setFullName(request.getFullName());
        user.setEmail(request.getEmail());
        user.setPhone(request.getPhone());
        user.setPasswordHash(passwordEncoder.encode(request.getPassword()));
        user.setDateOfBirth(request.getDateOfBirth());
        user.setGender(request.getGender());
        user.setGovtIdNumber(maskedAadhar);
        user.setGovtIdType("AADHAAR");
        user.setKycStatus("VERIFIED");
        user.setRole(ROLE_MEMBER); // Standard role for new users
        Role memberRole;
        if (community != null) {
            memberRole = roleRepository.findByNameIgnoreCaseAndCommunityId(ROLE_MEMBER, community.getId())
                    .orElseGet(() -> roleRepository.save(Role.builder()
                            .name(ROLE_MEMBER)
                            .communityId(community.getId())
                            .build()));
        } else {
            memberRole = roleRepository.findByNameIgnoreCaseAndCommunityIdIsNull(ROLE_MEMBER)
                    .orElseGet(() -> roleRepository.save(Role.builder()
                            .name(ROLE_MEMBER)
                            .build()));
        }
        user.setRoleEntity(memberRole);
        user.setIsActive(true);
        user.setCommunity(community);
        user.setFlatNo(request.getFlatNo());
        user.setBlock(request.getBlock());

        AppUser saved = userRepository.save(user);
        auditLog.record(AuditLogService.Action.REGISTER, saved.getId(), saved.getEmail());
        auditService.record(
                com.manacommunity.common.enums.AuditAction.USER_CREATED,
                com.manacommunity.common.enums.AuditModule.USER_MANAGEMENT,
                "AppUser", String.valueOf(saved.getId()),
                null,
                "role=MEMBER, community=" + (community != null ? community.getId() : "none"));
        return buildAuthResponse(saved, "Registration & KYC successful!");
    }

    @Override
    @Transactional
    public AuthResponse loginUser(LoginRequest request) {
        AppUser user = userRepository.findByEmail(request.getEmail())
                .orElseThrow(() -> {
                    // Audit the attempt, but don't reveal whether the email exists.
                    auditLog.record(AuditLogService.Action.LOGIN_FAILED, request.getEmail());
                    return new ManaCommunityException("Invalid email or password.",
                            HttpStatus.UNAUTHORIZED, "INVALID_CREDENTIALS");
                });

        // 1. Refuse if the account is currently locked.
        if (user.getLockedUntil() != null && user.getLockedUntil().isAfter(LocalDateTime.now())) {
            long minutes = Math.max(1, Duration.between(LocalDateTime.now(), user.getLockedUntil()).toMinutes() + 1);
            auditLog.record(AuditLogService.Action.LOGIN_LOCKED, user.getId(), user.getEmail());
            throw new ManaCommunityException(
                    "Account locked due to too many failed attempts. Try again in " + minutes + " minute(s).",
                    HttpStatus.LOCKED, "ACCOUNT_LOCKED");
        }

        // 2. Wrong password -> count the failure and possibly lock.
        String rawPassword = resolveRawPassword(request);
        if (rawPassword == null || !passwordEncoder.matches(rawPassword, user.getPasswordHash())) {
            registerFailedAttempt(user);
            throw new ManaCommunityException("Invalid email or password.",
                    HttpStatus.UNAUTHORIZED, "INVALID_CREDENTIALS");
        }

        // 3. Success → clear any prior failures and issue tokens.
        if (user.getFailedLoginAttempts() != 0 || user.getLockedUntil() != null) {
            user.setFailedLoginAttempts(0);
            user.setLockedUntil(null);
            userRepository.save(user);
        }

        // 3b. Check if user has MFA enabled
        if (Boolean.TRUE.equals(user.getMfaEnabled()) && user.getMfaSecret() != null) {
            AuthResponse mfaChallenge = new AuthResponse();
            mfaChallenge.setUserId(String.valueOf(user.getId()));
            mfaChallenge.setEmail(user.getEmail());
            mfaChallenge.setFullName(user.getFullName());
            mfaChallenge.setRole(user.getRole());
            mfaChallenge.setMfaRequired(true);
            mfaChallenge.setMessage("MFA verification required. Please enter 6-digit TOTP code.");
            return mfaChallenge;
        }

        auditLog.record(AuditLogService.Action.LOGIN_SUCCESS, user.getId(), user.getEmail());
        sessionService.startSession(user.getId(), user.getEmail());
        return buildAuthResponse(user, "Login successful!");
    }

    /** Increments the failure counter and locks the account once the role's threshold is hit. */
    private void registerFailedAttempt(AppUser user) {
        int attempts = (user.getFailedLoginAttempts() == null ? 0 : user.getFailedLoginAttempts()) + 1;
        user.setFailedLoginAttempts(attempts);
        int max = isAdmin(user) ? MAX_ATTEMPTS_ADMIN : MAX_ATTEMPTS_USER;
        if (attempts >= max) {
            user.setLockedUntil(LocalDateTime.now().plus(LOCK_DURATION));
            user.setFailedLoginAttempts(0); // reset the counter for the next window
            userRepository.save(user);
            auditLog.record(AuditLogService.Action.ACCOUNT_LOCKED, user.getId(), user.getEmail());
        } else {
            userRepository.save(user);
            auditLog.record(AuditLogService.Action.LOGIN_FAILED, user.getId(), user.getEmail());
        }
    }

    private boolean isAdmin(AppUser user) {
        return user.getRole() != null && ADMIN_ROLES.contains(user.getRole().toUpperCase());
    }

    @Override
    @Transactional
    public AuthResponse refreshToken(String refreshToken) {
        if (refreshToken == null || refreshToken.isBlank()
                || !jwtTokenProvider.validateToken(refreshToken)
                || !jwtTokenProvider.isRefreshToken(refreshToken)) {
            auditLog.record(AuditLogService.Action.TOKEN_REFRESH_FAILED, (String) null);
            throw new ManaCommunityException("Session expired. Please log in again.",
                    HttpStatus.UNAUTHORIZED, "INVALID_REFRESH_TOKEN");
        }

        Long userId = jwtTokenProvider.getUserId(refreshToken);
        AppUser user = (userId == null) ? null : userRepository.findById(userId).orElse(null);
        if (user == null || Boolean.FALSE.equals(user.getIsActive())) {
            auditLog.record(AuditLogService.Action.TOKEN_REFRESH_FAILED, userId, user == null ? null : user.getEmail());
            throw new ManaCommunityException("Session is no longer valid. Please log in again.",
                    HttpStatus.UNAUTHORIZED, "INVALID_REFRESH_TOKEN");
        }

        auditLog.record(AuditLogService.Action.TOKEN_REFRESH, user.getId(), user.getEmail());
        // Rotation: issue a brand-new access + refresh pair on every refresh.
        return buildAuthResponse(user, "Token refreshed.");
    }

    @Override
    public void logout(Long userId, String email) {
        // Stateless tokens cannot be revoked server-side; the client discards them.
        // Short access-token lifetimes keep the post-logout exposure window small.
        auditLog.record(AuditLogService.Action.LOGOUT, userId, email);
        sessionService.endSession(userId);
    }

    /** Builds the standard auth payload with a fresh access + refresh token pair. */
    private AuthResponse buildAuthResponse(AppUser user, String message) {
        AuthResponse response = new AuthResponse(
                String.valueOf(user.getId()),
                message,
                jwtTokenProvider.generateToken(user),
                user.getFullName(),
                user.getEmail(),
                user.getRole(),
                user.getCommunity() != null ? user.getCommunity().getId() : null,
                user.getDateOfBirth()
        );
        response.setRefreshToken(jwtTokenProvider.generateRefreshToken(user));
        
        java.util.List<String> enabledModules = user.getCommunity() != null
                ? communityModuleRepository.findEnabledByCommunityId(user.getCommunity().getId())
                        .stream()
                        .map(CommunityModule::getModuleKey)
                        .toList()
                : java.util.Collections.emptyList();
        response.setEnabledModules(enabledModules);

        return response;
    }

    @Override
    @Transactional(readOnly = true)
    public List<CommunityWorkspaceResponse> getUserCommunities(Long userId) {
        if (userId == null) {
            throw new com.manacommunity.common.exception.UnauthorizedActionException("Authentication required");
        }
        AppUser user = userRepository.findById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User", userId));
        if (isAdmin(user) && ROLE_SUPER_ADMIN.equalsIgnoreCase(user.getRole())) {
            Long currentId = user.getCommunity() != null ? user.getCommunity().getId() : null;
            return communityRepository.findByActiveTrueOrderByNameAsc().stream()
                    .map(c -> CommunityWorkspaceResponse.builder()
                            .id(c.getId())
                            .name(c.getName())
                            .type(c.getType())
                            .role(user.getRole())
                            .current(currentId != null && currentId.equals(c.getId()))
                            .build())
                    .toList();
        }
        if (user.getCommunity() == null || !Boolean.TRUE.equals(user.getCommunity().getActive())) {
            return List.of();
        }
        Community c = user.getCommunity();
        return List.of(CommunityWorkspaceResponse.builder()
                .id(c.getId())
                .name(c.getName())
                .type(c.getType())
                .role(user.getRole())
                .current(true)
                .build());
    }

    @Override
    @Transactional
    public AuthResponse switchCommunity(Long userId, Long targetCommunityId) {
        if (userId == null || targetCommunityId == null) {
            throw new com.manacommunity.common.exception.UnauthorizedActionException(
                    "Authenticated user and communityId are required");
        }
        AppUser user = userRepository.findById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User", userId));
        if (Boolean.FALSE.equals(user.getIsActive())) {
            throw new ManaCommunityException("Account is inactive", HttpStatus.UNAUTHORIZED, "ACCOUNT_INACTIVE");
        }
        Community target = communityRepository.findById(targetCommunityId)
                .orElseThrow(() -> new ResourceNotFoundException("Community", targetCommunityId));
        if (!Boolean.TRUE.equals(target.getActive())) {
            throw new ManaCommunityException("Target community is inactive", HttpStatus.BAD_REQUEST, "COMMUNITY_INACTIVE");
        }

        boolean isSuperAdmin = ROLE_SUPER_ADMIN.equalsIgnoreCase(user.getRole());
        Long currentCommunityId = user.getCommunity() != null ? user.getCommunity().getId() : null;
        if (!isSuperAdmin && !targetCommunityId.equals(currentCommunityId)) {
            throw new com.manacommunity.common.exception.UnauthorizedActionException(
                    "Access denied: user does not hold an active membership in community " + targetCommunityId);
        }

        user.rememberRoleCommunity();
        user.setCommunity(target);
        if (isSuperAdmin) {
            user = userRepository.save(user);
        }
        auditService.record(
                AuditAction.CONFIG_UPDATED,
                AuditModule.IDENTITY,
                "AppUser", String.valueOf(user.getId()),
                String.valueOf(currentCommunityId),
                "switchedCommunity=" + targetCommunityId);
        return buildAuthResponse(user, "Community workspace switched.");
    }

    @Override
    @Transactional
    public void initiatePasswordReset(String email) {
        if (email == null || email.isBlank() || otpService == null) {
            return;
        }
        // Always return generic success to prevent account enumeration.
        userRepository.findByEmail(email.trim().toLowerCase())
                .filter(u -> !Boolean.FALSE.equals(u.getIsActive()))
                .ifPresent(u -> otpService.send(u.getEmail(), u.getFullName()));
    }

    @Override
    @Transactional
    public void completePasswordReset(ResetPasswordRequest request) {
        if (otpService == null) {
            throw new ManaCommunityException("OTP service unavailable", HttpStatus.SERVICE_UNAVAILABLE, "OTP_UNAVAILABLE");
        }
        String normalizedEmail = request.getEmail().trim().toLowerCase();
        OtpResponse otpResult = otpService.verify(normalizedEmail, request.getOtpCode());
        if (!otpResult.verified()) {
            throw new ManaCommunityException(otpResult.message(), HttpStatus.BAD_REQUEST, "INVALID_OTP");
        }

        AppUser user = userRepository.findByEmail(normalizedEmail)
                .orElseThrow(() -> new ManaCommunityException(
                        "Invalid password reset request", HttpStatus.BAD_REQUEST, "INVALID_RESET_REQUEST"));

        String communityName = user.getCommunity() != null ? user.getCommunity().getName() : null;
        PasswordPolicy.validate(request.getNewPassword(), java.util.Arrays.asList(
                user.getEmail(), user.getFullName(), user.getPhone(), communityName));

        user.setPasswordHash(passwordEncoder.encode(request.getNewPassword()));
        user.setFailedLoginAttempts(0);
        user.setLockedUntil(null);
        userRepository.save(user);

        sessionService.endSession(user.getId());
        auditLog.record(AuditLogService.Action.PASSWORD_CHANGED, user.getId(), user.getEmail());
        auditService.record(AuditAction.PASSWORD_RESET, AuditModule.IDENTITY,
                "AppUser", String.valueOf(user.getId()), null, "password_reset_verified");
    }

    private String resolveRawPassword(LoginRequest request) {
        if (request.getEncryptedPassword() != null && !request.getEncryptedPassword().isBlank()) {
            if (rsaLoginKeyService == null) {
                throw new ManaCommunityException("Encrypted login unavailable",
                        HttpStatus.BAD_REQUEST, "RSA_UNAVAILABLE");
            }
            return rsaLoginKeyService.decryptPassword(request.getEncryptedPassword());
        }
        return request.getPassword();
    }

    @Override
    public boolean submitKyc(Long userId, KycRequest req) {
        AppUser user = userRepository.findById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User", userId));

        if (req.getConsentGiven() == null || !req.getConsentGiven())
            throw new ManaCommunityException("KYC consent is required to proceed.",
                    org.springframework.http.HttpStatus.BAD_REQUEST, "KYC_CONSENT_MISSING");

        user.setGovtIdType(req.getGovtIdType().name());
        user.setGovtIdNumber(fieldEncryptionService.encrypt(req.getGovtIdNumber()));
        user.setKycStatus("PENDING");
        userRepository.save(user);
        return true;
    }

    private String maskAadharNumber(String aadhar) {
        if (aadhar == null || aadhar.length() < 4)
            return "INVALID_ID";
        return "XXXX-XXXX-" + aadhar.substring(aadhar.length() - 4);
    }
}
