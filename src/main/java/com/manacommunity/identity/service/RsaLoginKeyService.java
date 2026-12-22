package com.manacommunity.identity.service;

import com.manacommunity.common.exception.ManaCommunityException;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;

import javax.crypto.Cipher;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.MGF1ParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import java.util.Base64;
import java.util.UUID;

/**
 * Provides an asymmetric RSA-2048 keypair for portal login credential encryption
 * ({@code GET /api/auth/public-key}) and decrypts {@code encryptedPassword} payloads.
 */
@Service
public class RsaLoginKeyService {

    private final KeyPair keyPair;
    private final String keyId;

    public RsaLoginKeyService() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            this.keyPair = generator.generateKeyPair();
            this.keyId = UUID.randomUUID().toString();
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to initialize RSA login keypair", ex);
        }
    }

    public String getKeyId() {
        return keyId;
    }

    public PublicKey getPublicKey() {
        return keyPair.getPublic();
    }

    public String getPublicKeyPem() {
        String base64 = Base64.getMimeEncoder(64, new byte[]{'\n'})
                .encodeToString(keyPair.getPublic().getEncoded());
        return "-----BEGIN PUBLIC KEY-----\n" + base64 + "\n-----END PUBLIC KEY-----";
    }

    public String decryptPassword(String base64Ciphertext) {
        if (base64Ciphertext == null || base64Ciphertext.isBlank()) {
            throw new ManaCommunityException("Encrypted password must not be blank",
                    HttpStatus.BAD_REQUEST, "INVALID_ENCRYPTED_CREDENTIAL");
        }
        byte[] encrypted = Base64.getDecoder().decode(base64Ciphertext.trim());
        PrivateKey privateKey = keyPair.getPrivate();
        try {
            Cipher oaepSha256 = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
            oaepSha256.init(Cipher.DECRYPT_MODE, privateKey,
                    new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT));
            return new String(oaepSha256.doFinal(encrypted), StandardCharsets.UTF_8);
        } catch (Exception oaepSha256Failure) {
            try {
                Cipher oaepDefault = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
                oaepDefault.init(Cipher.DECRYPT_MODE, privateKey);
                return new String(oaepDefault.doFinal(encrypted), StandardCharsets.UTF_8);
            } catch (Exception oaepDefaultFailure) {
                try {
                    Cipher pkcs1 = Cipher.getInstance("RSA/ECB/PKCS1Padding");
                    pkcs1.init(Cipher.DECRYPT_MODE, privateKey);
                    return new String(pkcs1.doFinal(encrypted), StandardCharsets.UTF_8);
                } catch (Exception ex) {
                    throw new ManaCommunityException("Failed to decrypt login credentials",
                            HttpStatus.BAD_REQUEST, "INVALID_ENCRYPTED_CREDENTIAL");
                }
            }
        }
    }
}
