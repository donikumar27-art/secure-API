package com.project.secure_api.controller;

import com.project.secure_api.model.BlockedIp;
import com.project.secure_api.model.RateLimitLog;
import com.project.secure_api.model.SecurityLog;
import com.project.secure_api.repository.ApiKeyRepository;
import com.project.secure_api.repository.BlockedIpRepository;
import com.project.secure_api.repository.RateLimitLogRepository;
import com.project.secure_api.repository.SecurityLogRepository;
import com.project.secure_api.repository.UserRepository;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/admin")
public class AdminController {

    private final UserRepository userRepository;
    private final ApiKeyRepository apiKeyRepository;
    private final RateLimitLogRepository rateLimitLogRepository;
    private final SecurityLogRepository securityLogRepository;
    private final BlockedIpRepository blockedIpRepository;

    public AdminController(UserRepository userRepository,
                           ApiKeyRepository apiKeyRepository,
                           RateLimitLogRepository rateLimitLogRepository,
                           SecurityLogRepository securityLogRepository,
                           BlockedIpRepository blockedIpRepository) {
        this.userRepository = userRepository;
        this.apiKeyRepository = apiKeyRepository;
        this.rateLimitLogRepository = rateLimitLogRepository;
        this.securityLogRepository = securityLogRepository;
        this.blockedIpRepository = blockedIpRepository;
    }

    @GetMapping("/stats")
    public Map<String, Long> stats() {
        Map<String, Long> s = new LinkedHashMap<>();
        s.put("Users", userRepository.count());
        s.put("API keys", apiKeyRepository.count());
        s.put("Requests logged", rateLimitLogRepository.count());
        s.put("Rate limited", rateLimitLogRepository.countByBlockedTrue());
        s.put("SQL injection attempts", securityLogRepository.countByEventType("SQL_INJECTION"));
        s.put("XSS attempts", securityLogRepository.countByEventType("XSS"));
        s.put("Invalid API keys", securityLogRepository.countByEventType("INVALID_API_KEY")
                + securityLogRepository.countByEventType("MISSING_API_KEY"));
        s.put("Blocked IPs", blockedIpRepository.count());
        return s;
    }

    @GetMapping("/security-logs")
    public List<SecurityLog> securityLogs() {
        return securityLogRepository.findTop50ByOrderByCreatedAtDesc();
    }

    @GetMapping("/rate-limit-logs")
    public List<RateLimitLog> rateLimitLogs() {
        return rateLimitLogRepository.findTop50ByOrderByCreatedAtDesc();
    }

    @GetMapping("/blocked-ips")
    public List<BlockedIp> blockedIps() {
        return blockedIpRepository.findAll();
    }

    @DeleteMapping("/blocked-ips/{id}")
    public ResponseEntity<String> unblock(@PathVariable Long id) {
        blockedIpRepository.deleteById(id);
        return ResponseEntity.ok("IP unblocked");
    }
}