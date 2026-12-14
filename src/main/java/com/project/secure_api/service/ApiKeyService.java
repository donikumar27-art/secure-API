package com.project.secure_api.service;

import com.project.secure_api.model.ApiKey;
import com.project.secure_api.model.User;
import com.project.secure_api.repository.ApiKeyRepository;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Optional;

@Service
public class ApiKeyService {

    private static final SecureRandom RANDOM = new SecureRandom();

    private final ApiKeyRepository apiKeyRepository;

    public ApiKeyService(ApiKeyRepository apiKeyRepository) {
        this.apiKeyRepository = apiKeyRepository;
    }

    public record CreatedKey(ApiKey entity, String rawKey) {
    }

    public CreatedKey create(User owner, String name) {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        String rawKey = "sk_" + Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);

        ApiKey key = new ApiKey();
        key.setName(name);
        key.setKeyHash(hash(rawKey));
        key.setKeyPrefix(rawKey.substring(0, 8));
        key.setOwner(owner);
        apiKeyRepository.save(key);

        return new CreatedKey(key, rawKey);
    }

    public Optional<ApiKey> validate(String rawKey) {
        return apiKeyRepository.findByKeyHash(hash(rawKey))
                .filter(ApiKey::isActive)
                .filter(k -> k.getExpiresAt() == null || k.getExpiresAt().isAfter(LocalDateTime.now()));
    }

    private String hash(String rawKey) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(rawKey.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}