package com.project.secure_api.model;

import jakarta.persistence.*;
import java.time.LocalDateTime;

@Entity
@Table(name = "blocked_ips")
public class BlockedIp {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, unique = true)
    private String ipAddress;

    private String reason;
    private LocalDateTime blockedAt = LocalDateTime.now();
    private LocalDateTime expiresAt;   // null = blocked permanently

    public BlockedIp() {}

    public BlockedIp(String ipAddress, String reason, LocalDateTime expiresAt) {
        this.ipAddress = ipAddress;
        this.reason = reason;
        this.expiresAt = expiresAt;
    }

    public Long getId() { return id; }
    public String getIpAddress() { return ipAddress; }
    public String getReason() { return reason; }
    public LocalDateTime getBlockedAt() { return blockedAt; }
    public LocalDateTime getExpiresAt() { return expiresAt; }
}