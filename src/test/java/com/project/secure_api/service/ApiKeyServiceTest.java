package com.project.secure_api.service;

import com.project.secure_api.model.ApiKey;
import com.project.secure_api.model.User;
import com.project.secure_api.repository.ApiKeyRepository;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

class ApiKeyServiceTest {

    private final ApiKeyRepository repository = mock(ApiKeyRepository.class);
    private final ApiKeyService service = new ApiKeyService(repository);

    @Test
    void createdKeyIsStoredAsHashNotPlainText() {
        ApiKeyService.CreatedKey created = service.create(new User("john", "x", "ROLE_USER"), "test");

        assertTrue(created.rawKey().startsWith("sk_"));
        assertNotEquals(created.rawKey(), created.entity().getKeyHash());
        assertEquals(created.rawKey().substring(0, 8), created.entity().getKeyPrefix());
        verify(repository).save(any(ApiKey.class));
    }

    @Test
    void unknownKeyIsInvalid() {
        when(repository.findByKeyHash(anyString())).thenReturn(Optional.empty());
        assertTrue(service.validate("sk_fake").isEmpty());
    }

    @Test
    void revokedKeyIsInvalid() {
        ApiKey key = new ApiKey();
        key.setActive(false);
        when(repository.findByKeyHash(anyString())).thenReturn(Optional.of(key));
        assertTrue(service.validate("sk_any").isEmpty());
    }

    @Test
    void expiredKeyIsInvalid() {
        ApiKey key = new ApiKey();
        key.setExpiresAt(LocalDateTime.now().minusDays(1));
        when(repository.findByKeyHash(anyString())).thenReturn(Optional.of(key));
        assertTrue(service.validate("sk_any").isEmpty());
    }

    @Test
    void activeKeyIsValid() {
        ApiKey key = new ApiKey();
        when(repository.findByKeyHash(anyString())).thenReturn(Optional.of(key));
        assertTrue(service.validate("sk_any").isPresent());
    }
}