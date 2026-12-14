package com.project.secure_api.repository;

import com.project.secure_api.model.ApiKey;
import com.project.secure_api.model.User;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;
import java.util.Optional;

public interface ApiKeyRepository extends JpaRepository<ApiKey, Long> {
    Optional<ApiKey> findByKeyHash(String keyHash);
    List<ApiKey> findByOwner(User owner);
    Optional<ApiKey> findByIdAndOwner(Long id, User owner);
}