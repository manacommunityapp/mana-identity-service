package com.manacommunity.identity;

import com.manacommunity.common.event.DomainEventMessage;
import com.manacommunity.common.exception.ManaCommunityException;
import com.manacommunity.common.exception.UnauthorizedActionException;
import com.manacommunity.common.model.Community;
import com.manacommunity.common.model.CommunityModule;
import com.manacommunity.common.model.Role;
import com.manacommunity.common.notification.NotificationClient;
import com.manacommunity.common.security.AuditLogService;
import com.manacommunity.common.security.AuditService;
import com.manacommunity.common.security.JwtKeyStore;
import com.manacommunity.common.security.JwtTokenProvider;
import com.manacommunity.common.user.model.AppUser;
import com.manacommunity.common.user.repository.AppUserRepository;
import com.manacommunity.identity.config.RegistrationSecurityProperties;
import com.manacommunity.identity.model.EmailOtp;
import com.manacommunity.identity.repository.CommunityModuleRepository;
import com.manacommunity.identity.repository.CommunityRepository;
import com.manacommunity.identity.repository.EmailOtpRepository;
import com.manacommunity.identity.repository.RoleRepository;
import com.manacommunity.identity.service.FieldEncryptionService;
import com.manacommunity.identity.service.OtpService;
import com.manacommunity.identity.service.RsaLoginKeyService;
import com.manacommunity.identity.user.dto.AuthResponse;
import com.manacommunity.identity.user.dto.LoginRequest;
import com.manacommunity.identity.user.dto.RegisterRequest;
import com.manacommunity.identity.user.dto.ResetPasswordRequest;
import com.manacommunity.identity.user.security.SessionService;
import com.manacommunity.identity.user.service.impl.AuthServiceImpl;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.util.ReflectionTestUtils;

import javax.crypto.Cipher;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class IdentityBoundaryAndAuthTest {

    @Mock AppUserRepository userRepository;
    @Mock CommunityRepository communityRepository;
    @Mock CommunityModuleRepository communityModuleRepository;
    @Mock RoleRepository roleRepository;
    @Mock AuditLogService auditLogService;
    @Mock AuditService auditService;
    @Mock SessionService sessionService;
    @Mock FieldEncryptionService fieldEncryptionService;
    @Mock EmailOtpRepository emailOtpRepository;
    @Mock NotificationClient notificationClient;

    private final PasswordEncoder passwordEncoder = new BCryptPasswordEncoder();
    private final RsaLoginKeyService rsaLoginKeyService = new RsaLoginKeyService();
    private JwtTokenProvider jwtTokenProvider;
    private OtpService otpService;
    private AuthServiceImpl authService;

    @BeforeEach
    void setUp() {
        jwtTokenProvider = new JwtTokenProvider(
                new JwtKeyStore("identity-test-secret-0123456789abcdef0123456789abcdef0123456789", "k1", null),
                900_000L,
                604_800_000L,
                "mana-community"
        );
        RegistrationSecurityProperties regProps = new RegistrationSecurityProperties();
        otpService = new OtpService(regProps, emailOtpRepository, passwordEncoder);
        otpService.setNotificationClient(notificationClient);

        authService = new AuthServiceImpl();
        ReflectionTestUtils.setField(authService, "userRepository", userRepository);
        ReflectionTestUtils.setField(authService, "communityRepository", communityRepository);
        ReflectionTestUtils.setField(authService, "communityModuleRepository", communityModuleRepository);
        ReflectionTestUtils.setField(authService, "roleRepository", roleRepository);
        ReflectionTestUtils.setField(authService, "passwordEncoder", passwordEncoder);
        ReflectionTestUtils.setField(authService, "jwtTokenProvider", jwtTokenProvider);
        ReflectionTestUtils.setField(authService, "auditLog", auditLogService);
        ReflectionTestUtils.setField(authService, "auditService", auditService);
        ReflectionTestUtils.setField(authService, "sessionService", sessionService);
        ReflectionTestUtils.setField(authService, "fieldEncryptionService", fieldEncryptionService);
        ReflectionTestUtils.setField(authService, "rsaLoginKeyService", rsaLoginKeyService);
        ReflectionTestUtils.setField(authService, "otpService", otpService);
    }

    @Test
    void loginAcceptsRsaEncryptedPasswordFromPublicKey() throws Exception {
        Community c1 = Community.builder().id(1L).name("Emerald").type("APARTMENT").active(true).build();
        AppUser user = AppUser.builder()
                .id(42L)
                .email("resident@mana.test")
                .fullName("Resident One")
                .passwordHash(passwordEncoder.encode("StrongP@ssword99!"))
                .role("MEMBER")
                .community(c1)
                .isActive(true)
                .failedLoginAttempts(0)
                .build();

        when(userRepository.findByEmail("resident@mana.test")).thenReturn(Optional.of(user));
        when(communityModuleRepository.findEnabledByCommunityId(1L))
                .thenReturn(List.of(CommunityModule.builder().moduleKey("MARKETPLACE").build()));

        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        cipher.init(Cipher.ENCRYPT_MODE, rsaLoginKeyService.getPublicKey());
        String encrypted = Base64.getEncoder().encodeToString(
                cipher.doFinal("StrongP@ssword99!".getBytes(StandardCharsets.UTF_8)));

        LoginRequest req = new LoginRequest();
        req.setEmail("resident@mana.test");
        req.setEncryptedPassword(encrypted);
        req.setKeyId(rsaLoginKeyService.getKeyId());

        AuthResponse resp = authService.loginUser(req);
        assertThat(resp.getToken()).isNotBlank();
        assertThat(resp.getRefreshToken()).isNotBlank();
        assertThat(resp.getCommunityId()).isEqualTo(1L);
        assertThat(resp.getEnabledModules()).containsExactly("MARKETPLACE");
        verify(sessionService).startSession(42L, "resident@mana.test");
    }

    @Test
    void switchCommunityBlocksUnauthorizedCrossCommunitySwitchAndAllowsSuperAdmin() {
        Community c1 = Community.builder().id(1L).name("C1").type("APARTMENT").active(true).build();
        Community c2 = Community.builder().id(2L).name("C2").type("APARTMENT").active(true).build();

        AppUser resident = AppUser.builder()
                .id(10L).email("r@mana.test").role("MEMBER").community(c1).isActive(true).build();
        when(userRepository.findById(10L)).thenReturn(Optional.of(resident));
        when(communityRepository.findById(2L)).thenReturn(Optional.of(c2));

        assertThatThrownBy(() -> authService.switchCommunity(10L, 2L))
                .isInstanceOf(UnauthorizedActionException.class);

        AppUser superAdmin = AppUser.builder()
                .id(99L).email("sa@mana.test").fullName("SA").role("SUPER_ADMIN").community(c1).isActive(true).build();
        when(userRepository.findById(99L)).thenReturn(Optional.of(superAdmin));
        when(userRepository.save(any(AppUser.class))).thenAnswer(inv -> inv.getArgument(0));
        when(communityModuleRepository.findEnabledByCommunityId(2L)).thenReturn(List.of());

        AuthResponse switched = authService.switchCommunity(99L, 2L);
        assertThat(switched.getCommunityId()).isEqualTo(2L);
        assertThat(switched.getToken()).isNotBlank();
        assertThat(superAdmin.getRoleCommunityId()).isEqualTo(1L);
    }

    @Test
    void otpAndPasswordResetDelegateDeliveryToNotificationClient() {
        AppUser user = AppUser.builder()
                .id(7L)
                .email("alex@mana.test")
                .fullName("Alex")
                .phone("9999999999")
                .passwordHash(passwordEncoder.encode("OldPass123!"))
                .role("MEMBER")
                .isActive(true)
                .build();

        when(userRepository.findByEmail("alex@mana.test")).thenReturn(Optional.of(user));
        when(emailOtpRepository.countByEmailAndCreatedAtAfter(eq("alex@mana.test"), any())).thenReturn(0L);
        when(emailOtpRepository.save(any(EmailOtp.class))).thenAnswer(inv -> inv.getArgument(0));
        when(notificationClient.publishDomainEvent(any(DomainEventMessage.class))).thenReturn(true);

        authService.initiatePasswordReset("alex@mana.test");

        ArgumentCaptor<DomainEventMessage> eventCaptor = ArgumentCaptor.forClass(DomainEventMessage.class);
        verify(notificationClient).publishDomainEvent(eventCaptor.capture());
        assertThat(eventCaptor.getValue().getEventType()).isEqualTo("AUTH_OTP_REQUESTED");

        EmailOtp storedOtp = EmailOtp.builder()
                .email("alex@mana.test")
                .codeHash(passwordEncoder.encode("123456"))
                .expiresAt(LocalDateTime.now().plusMinutes(5))
                .attempts(0)
                .consumed(false)
                .verified(false)
                .build();
        when(emailOtpRepository.findFirstByEmailAndConsumedFalseOrderByCreatedAtDesc("alex@mana.test"))
                .thenReturn(Optional.of(storedOtp));
        when(userRepository.save(any(AppUser.class))).thenAnswer(inv -> inv.getArgument(0));

        ResetPasswordRequest resetReq = new ResetPasswordRequest();
        resetReq.setEmail("alex@mana.test");
        resetReq.setOtpCode("123456");
        resetReq.setNewPassword("N3wStr0ng!Pass#2026");

        authService.completePasswordReset(resetReq);
        assertThat(passwordEncoder.matches("N3wStr0ng!Pass#2026", user.getPasswordHash())).isTrue();
        verify(sessionService).endSession(7L);

        // Wrong OTP fails cleanly
        ResetPasswordRequest badReq = new ResetPasswordRequest();
        badReq.setEmail("alex@mana.test");
        badReq.setOtpCode("000000");
        badReq.setNewPassword("N3wStr0ng!Pass#2026");
        assertThatThrownBy(() -> authService.completePasswordReset(badReq))
                .isInstanceOf(ManaCommunityException.class);
    }

    @Test
    void registerUserAllowsStandalonePersonalAccountWithoutInviteCodeOrFlat() {
        RegisterRequest req = new RegisterRequest();
        req.setFullName("Standalone User");
        req.setEmail("open@mana.test");
        req.setPhone("9876543210");
        req.setPassword("K9#vQ2!zP8mX@41");
        req.setDateOfBirth(java.time.LocalDate.of(1995, 5, 10));
        req.setGender("OTHER");
        req.setInviteCode(null);
        req.setFlatNo(null);

        Role globalMember = Role.builder().id(9L).name("MEMBER").build();
        when(userRepository.existsByEmail("open@mana.test")).thenReturn(false);
        when(userRepository.existsByPhone("9876543210")).thenReturn(false);
        when(roleRepository.findByNameIgnoreCaseAndCommunityIdIsNull("MEMBER")).thenReturn(Optional.of(globalMember));
        when(userRepository.save(any(AppUser.class))).thenAnswer(inv -> {
            AppUser u = inv.getArgument(0);
            u.setId(55L);
            return u;
        });

        AuthResponse res = authService.registerUser(req);

        assertThat(res.getUserId()).isEqualTo("55");
        assertThat(res.getToken()).isNotBlank();
        verifyNoInteractions(communityRepository);

        ArgumentCaptor<AppUser> captor = ArgumentCaptor.forClass(AppUser.class);
        verify(userRepository).save(captor.capture());
        assertThat(captor.getValue().getCommunity()).isNull();
        assertThat(captor.getValue().getFlatNo()).isNull();
        assertThat(captor.getValue().getRoleEntity()).isEqualTo(globalMember);
    }
}
