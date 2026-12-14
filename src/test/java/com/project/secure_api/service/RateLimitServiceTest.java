package com.project.secure_api.service;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class RateLimitServiceTest {

    private final RateLimitService service = new RateLimitService();

    @Test
    void allowsRequestsUpToTheLimitThenBlocks() {
        for (int i = 0; i < 3; i++) {
            assertTrue(service.tryConsume("key:1", 3).isConsumed());
        }
        assertFalse(service.tryConsume("key:1", 3).isConsumed());
    }

    @Test
    void differentScopesHaveSeparateBuckets() {
        for (int i = 0; i < 3; i++) service.tryConsume("key:1", 3);
        assertTrue(service.tryConsume("key:2", 3).isConsumed());
    }
}