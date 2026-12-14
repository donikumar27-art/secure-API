package com.project.secure_api.service;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import org.junit.jupiter.api.Test;

import java.util.Base64;

import static org.junit.jupiter.api.Assertions.*;

class JwtServiceTest {

    private final String secret = Base64.getEncoder().encodeToString("a".repeat(32).getBytes());
    private final JwtService jwtService = new JwtService(secret, 60_000);

    @Test
    void tokenContainsUsernameAndRole() {
        String token = jwtService.generateToken("john", "ROLE_USER");
        Claims claims = jwtService.parseClaims(token);
        assertEquals("john", claims.getSubject());
        assertEquals("ROLE_USER", claims.get("role", String.class));
    }

    @Test
    void tamperedTokenIsRejected() {
        String token = jwtService.generateToken("john", "ROLE_USER");
        assertThrows(JwtException.class, () -> jwtService.parseClaims(token + "x"));
    }

    @Test
    void expiredTokenIsRejected() {
        JwtService shortLived = new JwtService(secret, -1000);
        String token = shortLived.generateToken("john", "ROLE_USER");
        assertThrows(JwtException.class, () -> shortLived.parseClaims(token));
    }
}