package com.project.secure_api.config;

import com.project.secure_api.model.RateLimitLog;
import com.project.secure_api.model.RateLimitRule;
import com.project.secure_api.model.SecurityLog;
import com.project.secure_api.repository.RateLimitLogRepository;
import com.project.secure_api.repository.RateLimitRuleRepository;
import com.project.secure_api.repository.SecurityLogRepository;
import com.project.secure_api.service.RateLimitService;
import io.github.bucket4j.ConsumptionProbe;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

@Component
public class RateLimitFilter extends OncePerRequestFilter {

    private static final int DEFAULT_LOGIN_LIMIT = 5;

    private final RateLimitService rateLimitService;
    private final RateLimitRuleRepository ruleRepository;
    private final RateLimitLogRepository rateLimitLogRepository;
    private final SecurityLogRepository securityLogRepository;

    public RateLimitFilter(RateLimitService rateLimitService,
                           RateLimitRuleRepository ruleRepository,
                           RateLimitLogRepository rateLimitLogRepository,
                           SecurityLogRepository securityLogRepository) {
        this.rateLimitService = rateLimitService;
        this.ruleRepository = ruleRepository;
        this.rateLimitLogRepository = rateLimitLogRepository;
        this.securityLogRepository = securityLogRepository;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI();
        return !(path.startsWith("/api/data/") || path.equals("/api/auth/login"));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {

        String path = request.getRequestURI();
        String ip = request.getRemoteAddr();
        Long apiKeyId = (Long) request.getAttribute("apiKeyId");

        String scope;
        int limit;

        if (apiKeyId != null) {
            scope = "key:" + apiKeyId;
            limit = (Integer) request.getAttribute("apiKeyLimit");
        } else {
            scope = "ip:" + ip + ":" + path;
            limit = ruleRepository.findByActiveTrue().stream()
                    .filter(r -> r.getEndpointPattern() != null && path.startsWith(r.getEndpointPattern()))
                    .map(RateLimitRule::getRequestsPerMinute)
                    .findFirst()
                    .orElse(DEFAULT_LOGIN_LIMIT);
        }

        ConsumptionProbe probe = rateLimitService.tryConsume(scope, limit);

        if (probe.isConsumed()) {
            rateLimitLogRepository.save(new RateLimitLog(apiKeyId, ip, path, false));
            response.setHeader("X-RateLimit-Limit", String.valueOf(limit));
            response.setHeader("X-RateLimit-Remaining", String.valueOf(probe.getRemainingTokens()));
            filterChain.doFilter(request, response);
        } else {
            long retryAfter = Math.max(1, probe.getNanosToWaitForRefill() / 1_000_000_000);
            rateLimitLogRepository.save(new RateLimitLog(apiKeyId, ip, path, true));
            securityLogRepository.save(new SecurityLog("RATE_LIMITED", ip, path,
                    "Limit of " + limit + " requests per minute exceeded"));

            response.setStatus(429);
            response.setHeader("Retry-After", String.valueOf(retryAfter));
            response.setContentType("application/json");
            response.getWriter().write("{\"error\":\"Too many requests\",\"retryAfterSeconds\":" + retryAfter + "}");
        }
    }
}