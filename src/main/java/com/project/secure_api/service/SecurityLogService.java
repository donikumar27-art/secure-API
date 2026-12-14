package com.project.secure_api.service;

import com.project.secure_api.model.SecurityLog;
import com.project.secure_api.repository.SecurityLogRepository;
import org.springframework.stereotype.Service;

@Service
public class SecurityLogService {

    private final SecurityLogRepository repository;

    public SecurityLogService(SecurityLogRepository repository) {
        this.repository = repository;
    }

    public void log(String eventType, String ip, String endpoint, String details) {
        repository.save(new SecurityLog(eventType, ip, endpoint, details));
    }
}