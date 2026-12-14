package com.project.secure_api.dto;

public record CreatedKeyResponse(Long id, String name, String keyPrefix, String apiKey, String message) {
}