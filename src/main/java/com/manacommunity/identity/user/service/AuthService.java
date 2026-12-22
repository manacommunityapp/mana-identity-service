package com.manacommunity.identity.user.service;

import com.manacommunity.identity.user.dto.*;

import java.util.List;

public interface AuthService {
    AuthResponse registerUser(RegisterRequest request) throws Exception;

    AuthResponse loginUser(LoginRequest request) throws Exception;

    /** Exchanges a valid refresh token for a fresh access + refresh token pair (rotation). */
    AuthResponse refreshToken(String refreshToken);

    /** Records a logout for audit and closes active server-side sessions. */
    void logout(Long userId, String email);

    boolean submitKyc(Long userId, KycRequest req);

    List<CommunityWorkspaceResponse> getUserCommunities(Long userId);

    AuthResponse switchCommunity(Long userId, Long targetCommunityId);

    void initiatePasswordReset(String email);

    void completePasswordReset(ResetPasswordRequest request);
}
