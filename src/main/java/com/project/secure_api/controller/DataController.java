package com.project.secure_api.controller;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/data")
public class DataController {

    @GetMapping("/ping")
    public Map<String, String> ping() {
        return Map.of("message", "pong - your API key works");
    }
}