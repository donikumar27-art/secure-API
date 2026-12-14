package com.project.secure_api.controller;

import com.project.secure_api.dto.ApiKeyResponse;
import com.project.secure_api.dto.CreateKeyRequest;
import com.project.secure_api.dto.CreatedKeyResponse;
import com.project.secure_api.model.ApiKey;
import com.project.secure_api.model.User;
import com.project.secure_api.repository.ApiKeyRepository;
import com.project.secure_api.repository.UserRepository;
import com.project.secure_api.service.ApiKeyService;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/keys")
public class ApiKeyController {

    private final ApiKeyService apiKeyService;
    private final ApiKeyRepository apiKeyRepository;
    private final UserRepository userRepository;

    public ApiKeyController(ApiKeyService apiKeyService,
                            ApiKeyRepository apiKeyRepository,
                            UserRepository userRepository) {
        this.apiKeyService = apiKeyService;
        this.apiKeyRepository = apiKeyRepository;
        this.userRepository = userRepository;
    }

    @PostMapping
    public ResponseEntity<?> create(@RequestBody CreateKeyRequest request, Authentication authentication) {
        if (request.name() == null || request.name().isBlank()) {
            return ResponseEntity.badRequest().body("Key name is required");
        }
        User user = userRepository.findByUsername(authentication.getName()).orElseThrow();
        ApiKeyService.CreatedKey created = apiKeyService.create(user, request.name().trim());
        ApiKey k = created.entity();

        return ResponseEntity.ok(new CreatedKeyResponse(
                k.getId(), k.getName(), k.getKeyPrefix(), created.rawKey(),
                "Copy this key now. It will not be shown again."));
    }

    @GetMapping
    public List<ApiKeyResponse> list(Authentication authentication) {
        User user = userRepository.findByUsername(authentication.getName()).orElseThrow();
        return apiKeyRepository.findByOwner(user).stream()
                .map(k -> new ApiKeyResponse(k.getId(), k.getName(), k.getKeyPrefix(),
                        k.isActive(), k.getRequestsPerMinute(), k.getCreatedAt()))
                .toList();
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<String> revoke(@PathVariable Long id, Authentication authentication) {
        User user = userRepository.findByUsername(authentication.getName()).orElseThrow();
        return apiKeyRepository.findByIdAndOwner(id, user)
                .map(k -> {
                    k.setActive(false);
                    apiKeyRepository.save(k);
                    return ResponseEntity.ok("Key revoked");
                })
                .orElse(ResponseEntity.status(404).body("Key not found"));
    }
}