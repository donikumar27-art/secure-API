package com.project.secure_api.config;

import com.project.secure_api.model.ApiKey;
import com.project.secure_api.model.SecurityLog;
import com.project.secure_api.repository.SecurityLogRepository;
import com.project.secure_api.service.ApiKeyService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;
import java.util.Optional;

@Component
public class ApiKeyAuthenticationFilter extends OncePerRequestFilter {

    private final ApiKeyService apiKeyService;
    private final SecurityLogRepository securityLogRepository;

    public ApiKeyAuthenticationFilter(ApiKeyService apiKeyService,
                                      SecurityLogRepository securityLogRepository) {
        this.apiKeyService = apiKeyService;
        this.securityLogRepository = securityLogRepository;
    }

    // This filter only protects the "data" part of the API
    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !request.getRequestURI().startsWith("/api/data/");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {

        String rawKey = request.getHeader("X-API-Key");

        if (rawKey == null || rawKey.isBlank()) {
            reject(request, response, "MISSING_API_KEY", "Missing X-API-Key header");
            return;
        }

        Optional<ApiKey> found = apiKeyService.validate(rawKey);
        if (found.isEmpty()) {
            reject(request, response, "INVALID_API_KEY", "Invalid, revoked or expired API key");
            return;
        }

        ApiKey key = found.get();
        request.setAttribute("apiKeyId", key.getId());
        request.setAttribute("apiKeyLimit", key.getRequestsPerMinute());

        UsernamePasswordAuthenticationToken authentication = new UsernamePasswordAuthenticationToken(
                "apikey:" + key.getKeyPrefix(), null,
                List.of(new SimpleGrantedAuthority("ROLE_API_CLIENT")));
        SecurityContextHolder.getContext().setAuthentication(authentication);

        filterChain.doFilter(request, response);
    }

    private void reject(HttpServletRequest request, HttpServletResponse response,
                        String eventType, String message) throws IOException {
        securityLogRepository.save(new SecurityLog(
                eventType, request.getRemoteAddr(), request.getRequestURI(), message));

        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setContentType("application/json");
        response.getWriter().write("{\"error\":\"" + message + "\"}");
    }
}