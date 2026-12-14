package com.project.secure_api.repository;

import com.project.secure_api.model.SecurityLog;
import org.springframework.data.jpa.repository.JpaRepository;

import java.time.LocalDateTime;
import java.util.Collection;
import java.util.List;

public interface SecurityLogRepository extends JpaRepository<SecurityLog, Long> {
    List<SecurityLog> findTop50ByOrderByCreatedAtDesc();
    long countByEventType(String eventType);
    long countByIpAddressAndEventTypeInAndCreatedAtAfter(String ipAddress,
                                                         Collection<String> eventTypes,
                                                         LocalDateTime since);
}