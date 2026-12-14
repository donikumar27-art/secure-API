package com.project.secure_api.config;

import com.project.secure_api.model.RateLimitRule;
import com.project.secure_api.repository.RateLimitRuleRepository;
import org.springframework.boot.CommandLineRunner;
import org.springframework.stereotype.Component;

@Component
public class DataSeeder implements CommandLineRunner {

    private final RateLimitRuleRepository ruleRepository;

    public DataSeeder(RateLimitRuleRepository ruleRepository) {
        this.ruleRepository = ruleRepository;
    }

    @Override
    public void run(String... args) {
        if (ruleRepository.count() == 0) {
            RateLimitRule rule = new RateLimitRule();
            rule.setName("Login limit");
            rule.setEndpointPattern("/api/auth/login");
            rule.setRequestsPerMinute(5);
            rule.setActive(true);
            ruleRepository.save(rule);
        }
    }
}