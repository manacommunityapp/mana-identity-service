package com.manacommunity.identity.user.controller;

import com.manacommunity.common.user.security.UserPrincipal;
import com.manacommunity.identity.service.RsaLoginKeyService;
import com.manacommunity.identity.user.dto.*;
import com.manacommunity.identity.user.service.AuthService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

/**
 * Identity & Token controller for {@code mana-identity-service}.
 * Supports login (including RSA-encrypted portal credentials), registration,
 * token refresh rotation, workspace community switching, session logout, and
 * self-service password recovery.
 */
@RestController
@RequestMapping({"/api/auth", "/api/v1/auth"})
@RequiredArgsConstructor
public class AuthController {

    private final AuthService authService;
    private final RsaLoginKeyService rsaLoginKeyService;

    @GetMapping("/public-key")
    public ResponseEntity<PublicKeyResponse> getPublicKey() {
        return ResponseEntity.ok(PublicKeyResponse.builder()
                .keyId(rsaLoginKeyService.getKeyId())
                .algorithm("RSA-OAEP-256")
                .publicKey(rsaLoginKeyService.getPublicKeyPem())
                .build());
    }

    @PostMapping("/register")
    public ResponseEntity<AuthResponse> register(@Valid @RequestBody RegisterRequest request) throws Exception {
        AuthResponse response = authService.registerUser(request);
        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    @PostMapping("/login")
    public ResponseEntity<AuthResponse> login(@Valid @RequestBody LoginRequest request) throws Exception {
        return ResponseEntity.ok(authService.loginUser(request));
    }

    @PostMapping("/refresh")
    public ResponseEntity<AuthResponse> refresh(@Valid @RequestBody RefreshTokenRequest request) {
        return ResponseEntity.ok(authService.refreshToken(request.getRefreshToken()));
    }

    @PostMapping("/logout")
    @PreAuthorize("isAuthenticated()")
    public ResponseEntity<String> logout(@AuthenticationPrincipal UserPrincipal principal) {
        authService.logout(
                principal != null ? principal.getId() : null,
                principal != null ? principal.getUsername() : null);
        return ResponseEntity.ok("Logged out.");
    }

    @GetMapping("/communities")
    @PreAuthorize("isAuthenticated()")
    public ResponseEntity<List<CommunityWorkspaceResponse>> getCommunities(
            @AuthenticationPrincipal UserPrincipal principal) {
        return ResponseEntity.ok(authService.getUserCommunities(principal != null ? principal.getId() : null));
    }

    @PostMapping("/switch-community")
    @PreAuthorize("isAuthenticated()")
    public ResponseEntity<AuthResponse> switchCommunity(
            @AuthenticationPrincipal UserPrincipal principal,
            @Valid @RequestBody SwitchCommunityRequest request) {
        return ResponseEntity.ok(authService.switchCommunity(
                principal != null ? principal.getId() : null,
                request.getCommunityId()));
    }

    @PostMapping("/forgot-password")
    public ResponseEntity<Map<String, String>> forgotPassword(@Valid @RequestBody ForgotPasswordRequest request) {
        authService.initiatePasswordReset(request.getEmail());
        return ResponseEntity.ok(Map.of("message", "If an account exists for that email, a reset code has been sent."));
    }

    @PostMapping("/reset-password")
    public ResponseEntity<Map<String, String>> resetPassword(@Valid @RequestBody ResetPasswordRequest request) {
        authService.completePasswordReset(request);
        return ResponseEntity.ok(Map.of("message", "Password updated. Please sign in with your new password."));
    }
}
