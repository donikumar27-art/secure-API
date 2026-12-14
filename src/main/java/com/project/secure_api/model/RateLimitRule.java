package com.project.secure_api.model;

import jakarta.persistence.*;

@Entity
@Table(name = "rate_limit_rules")
public class RateLimitRule {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false)
    private String name;

    private String endpointPattern;   // e.g. /api/auth/login
    private int requestsPerMinute = 60;
    private boolean active = true;

    public RateLimitRule() {}

    public Long getId() { return id; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getEndpointPattern() { return endpointPattern; }
    public void setEndpointPattern(String endpointPattern) { this.endpointPattern = endpointPattern; }
    public int getRequestsPerMinute() { return requestsPerMinute; }
    public void setRequestsPerMinute(int requestsPerMinute) { this.requestsPerMinute = requestsPerMinute; }
    public boolean isActive() { return active; }
    public void setActive(boolean active) { this.active = active; }
}