package com.project.secure_api.config;

import com.project.secure_api.model.BlockedIp;
import com.project.secure_api.repository.BlockedIpRepository;
import com.project.secure_api.repository.SecurityLogRepository;
import com.project.secure_api.service.SecurityLogService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.LocalDateTime;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

@Component
public class RequestValidationFilter extends OncePerRequestFilter {

    private static final Pattern SQLI = Pattern.compile(
            "(?i)(\\bunion\\b\\s+(all\\s+)?select\\b"
            + "|\\bselect\\b.+\\bfrom\\b"
            + "|\\bdrop\\s+(table|database)\\b"
            + "|\\binsert\\s+into\\b"
            + "|\\bdelete\\s+from\\b"
            + "|'\\s*or\\s*'?\\d*'?\\s*=\\s*'?\\d*"
            + "|\\bor\\b\\s+\\d+\\s*=\\s*\\d+"
            + "|;\\s*(drop|delete|update|insert)\\b"
            + "|--\\s*$"
            + "|/\\*.*\\*/"
            + "|\\bsleep\\s*\\(|\\bbenchmark\\s*\\(|\\bxp_cmdshell\\b)");

    private static final Pattern XSS = Pattern.compile(
            "(?i)(<\\s*script|<\\s*/\\s*script|javascript\\s*:"
            + "|\\bon(error|load|click|mouseover|focus|submit)\\s*="
            + "|<\\s*iframe|<\\s*svg|<\\s*img[^>]*\\bsrc"
            + "|document\\.cookie|\\beval\\s*\\()");

    private static final Set<String> SKIPPED_HEADERS = Set.of("authorization", "x-api-key", "cookie");
    private static final long MAX_BODY_BYTES = 100_000;
    private static final int BLOCK_AFTER_ATTACKS = 3;
    private static final int BLOCK_MINUTES = 15;

    private final SecurityLogService securityLogService;
    private final SecurityLogRepository securityLogRepository;
    private final BlockedIpRepository blockedIpRepository;

    public RequestValidationFilter(SecurityLogService securityLogService,
                                   SecurityLogRepository securityLogRepository,
                                   BlockedIpRepository blockedIpRepository) {
        this.securityLogService = securityLogService;
        this.securityLogRepository = securityLogRepository;
        this.blockedIpRepository = blockedIpRepository;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {

        String ip = request.getRemoteAddr();
        String path = request.getRequestURI();

        if (request.getContentLengthLong() > MAX_BODY_BYTES) {
            securityLogService.log("OVERSIZED_REQUEST", ip, path, "Body larger than " + MAX_BODY_BYTES + " bytes");
            reply(response, 413, "Request too large");
            return;
        }

        // Login and register bodies hold passwords, which may legally contain symbols, so we skip them.
        String contentType = request.getContentType();
        boolean scanBody = contentType != null && contentType.contains("json")
                && !path.startsWith("/api/auth/");

        HttpServletRequest current = request;
        String body = null;
        if (scanBody) {
            CachedBodyRequestWrapper wrapper = new CachedBodyRequestWrapper(request);
            body = wrapper.getBodyAsString();
            current = wrapper;
        }

        // 1. Query parameters (names and values)
        for (Map.Entry<String, String[]> entry : current.getParameterMap().entrySet()) {
            String hit = check(entry.getKey());
            if (hit == null) {
                for (String v : entry.getValue()) {
                    hit = check(v);
                    if (hit != null) break;
                }
            }
            if (hit != null) {
                reject(ip, path, hit, "parameter '" + entry.getKey() + "'", response);
                return;
            }
        }

        // 2. Headers
        for (String name : Collections.list(current.getHeaderNames())) {
            if (SKIPPED_HEADERS.contains(name.toLowerCase())) continue;
            String hit = check(current.getHeader(name));
            if (hit != null) {
                reject(ip, path, hit, "header '" + name + "'", response);
                return;
            }
        }

        // 3. JSON body
        if (body != null) {
            String hit = check(body);
            if (hit != null) {
                reject(ip, path, hit, "request body", response);
                return;
            }
        }

        filterChain.doFilter(current, response);
    }

    private String check(String value) {
        if (value == null || value.isEmpty()) return null;
        if (SQLI.matcher(value).find()) return "SQL_INJECTION";
        if (XSS.matcher(value).find()) return "XSS";
        return null;
    }

    private void reject(String ip, String path, String type, String where, HttpServletResponse response)
            throws IOException {
        securityLogService.log(type, ip, path, "Suspicious input in " + where);

        long recent = securityLogRepository.countByIpAddressAndEventTypeInAndCreatedAtAfter(
                ip, List.of("SQL_INJECTION", "XSS"), LocalDateTime.now().minusMinutes(10));
        if (recent >= BLOCK_AFTER_ATTACKS && !blockedIpRepository.existsByIpAddress(ip)) {
            blockedIpRepository.save(new BlockedIp(ip, "Repeated malicious requests",
                    LocalDateTime.now().plusMinutes(BLOCK_MINUTES)));
            securityLogService.log("IP_BLOCKED", ip, path,
                    "Blocked for " + BLOCK_MINUTES + " minutes after " + recent + " attacks");
        }

        reply(response, 400, "Malicious request blocked");
    }

    private void reply(HttpServletResponse response, int status, String message) throws IOException {
        response.setStatus(status);
        response.setContentType("application/json");
        response.getWriter().write("{\"error\":\"" + message + "\"}");
    }
}