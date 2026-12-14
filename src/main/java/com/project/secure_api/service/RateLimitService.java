package com.project.secure_api.service;

import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import io.github.bucket4j.ConsumptionProbe;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class RateLimitService {

    private final Map<String, Bucket> buckets = new ConcurrentHashMap<>();

    public ConsumptionProbe tryConsume(String scope, int requestsPerMinute) {
        Bucket bucket = buckets.computeIfAbsent(scope + ":" + requestsPerMinute, k ->
                Bucket.builder()
                        .addLimit(Bandwidth.builder()
                                .capacity(requestsPerMinute)
                                .refillIntervally(requestsPerMinute, Duration.ofMinutes(1))
                                .build())
                        .build());
        return bucket.tryConsumeAndReturnRemaining(1);
    }
}