package com.project.secure_api.dto;

import java.time.LocalDateTime;

public record ApiKeyResponse(Long id, String name, String keyPrefix, boolean active,
                             int requestsPerMinute, LocalDateTime createdAt) {
}