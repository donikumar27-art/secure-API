package com.project.secure_api.model;

import jakarta.persistence.*;
import java.time.LocalDateTime;

@Entity
@Table(name = "security_logs")
public class SecurityLog {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private String eventType;   // e.g. LOGIN_FAILED, SQL_INJECTION, XSS, RATE_LIMITED
    private String ipAddress;
    private String endpoint;

    @Column(length = 500)
    private String details;

    private LocalDateTime createdAt = LocalDateTime.now();

    public SecurityLog() {}

    public SecurityLog(String eventType, String ipAddress, String endpoint, String details) {
        this.eventType = eventType;
        this.ipAddress = ipAddress;
        this.endpoint = endpoint;
        this.details = details != null && details.length() > 500 ? details.substring(0, 500) : details;
    }

    public Long getId() { return id; }
    public String getEventType() { return eventType; }
    public String getIpAddress() { return ipAddress; }
    public String getEndpoint() { return endpoint; }
    public String getDetails() { return details; }
    public LocalDateTime getCreatedAt() { return createdAt; }
}