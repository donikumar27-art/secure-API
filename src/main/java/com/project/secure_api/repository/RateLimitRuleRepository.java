package com.project.secure_api.repository;

import com.project.secure_api.model.RateLimitRule;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;

public interface RateLimitRuleRepository extends JpaRepository<RateLimitRule, Long> {
    List<RateLimitRule> findByActiveTrue();
}