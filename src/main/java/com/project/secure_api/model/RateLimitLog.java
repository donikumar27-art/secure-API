package com.project.secure_api.model;

import jakarta.persistence.*;
import java.time.LocalDateTime;

@Entity
@Table(name = "rate_limit_logs")
public class RateLimitLog {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private Long apiKeyId;
    private String ipAddress;
    private String endpoint;
    private boolean blocked;
    private LocalDateTime createdAt = LocalDateTime.now();

    public RateLimitLog() {}

    public RateLimitLog(Long apiKeyId, String ipAddress, String endpoint, boolean blocked) {
        this.apiKeyId = apiKeyId;
        this.ipAddress = ipAddress;
        this.endpoint = endpoint;
        this.blocked = blocked;
    }

    public Long getId() { return id; }
    public Long getApiKeyId() { return apiKeyId; }
    public String getIpAddress() { return ipAddress; }
    public String getEndpoint() { return endpoint; }
    public boolean isBlocked() { return blocked; }
    public LocalDateTime getCreatedAt() { return createdAt; }
}