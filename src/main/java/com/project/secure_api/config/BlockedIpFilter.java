package com.project.secure_api.config;

import com.project.secure_api.model.BlockedIp;
import com.project.secure_api.repository.BlockedIpRepository;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.LocalDateTime;
import java.util.Optional;

@Component
public class BlockedIpFilter extends OncePerRequestFilter {

    private final BlockedIpRepository blockedIpRepository;

    public BlockedIpFilter(BlockedIpRepository blockedIpRepository) {
        this.blockedIpRepository = blockedIpRepository;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {

        Optional<BlockedIp> blocked = blockedIpRepository.findByIpAddress(request.getRemoteAddr());

        if (blocked.isPresent()) {
            BlockedIp entry = blocked.get();
            boolean expired = entry.getExpiresAt() != null && entry.getExpiresAt().isBefore(LocalDateTime.now());

            if (expired) {
                blockedIpRepository.delete(entry);   // block time is over, let the request through
            } else {
                response.setStatus(HttpServletResponse.SC_FORBIDDEN);
                response.setContentType("application/json");
                response.getWriter().write("{\"error\":\"Your IP address is blocked\"}");
                return;
            }
        }

        filterChain.doFilter(request, response);
    }
}