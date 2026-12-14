package com.project.secure_api.repository;

import com.project.secure_api.model.RateLimitLog;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;

public interface RateLimitLogRepository extends JpaRepository<RateLimitLog, Long> {
    List<RateLimitLog> findTop50ByOrderByCreatedAtDesc();
    long countByBlockedTrue();
}