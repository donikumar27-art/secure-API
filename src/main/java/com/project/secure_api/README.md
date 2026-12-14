# API Security & Rate Limiting System

Spring Boot backend with an HTML dashboard for API key management, request throttling, threat protection and monitoring.

## Features
- User registration and login with BCrypt-hashed passwords
- JWT authentication (stateless) with roles (USER / ADMIN)
- API key management: create, list, revoke (keys stored as SHA-256 hashes, shown once)
- Rate limiting with Bucket4j: per API key and per IP on login, rules stored in MySQL
- Request validation: SQL injection and XSS detection in parameters, headers and JSON bodies
- Automatic IP blocking after repeated attacks
- Security logging and an admin dashboard with CSV report download

## Tech stack
Java 17, Spring Boot, Spring Security, Spring Data JPA, MySQL, JJWT, Bucket4j, HTML/CSS/JavaScript, JUnit 5, Mockito

## Setup
1. Install JDK 17 and MySQL.
2. Create the database: `CREATE DATABASE secure_api_db;`
3. Set your MySQL password and a JWT secret in `src/main/resources/application.properties`.
4. Run `./mvnw spring-boot:run`
5. Open http://localhost:8080

## Making a user admin
`UPDATE users SET role = 'ROLE_ADMIN' WHERE username = 'yourname' AND id > 0;` then log in again.

## API overview
| Method | Endpoint | Access |
|---|---|---|
| POST | /api/auth/register | public |
| POST | /api/auth/login | public (5 per minute per IP) |
| POST/GET/DELETE | /api/keys | logged-in user |
| GET | /api/data/ping | X-API-Key header (60 per minute per key) |
| GET/DELETE | /api/admin/** | admin only |

## Database tables
users, api_keys, rate_limit_logs, security_logs, rate_limit_rules, blocked_ips

## Screenshots
(add the images from the screenshots folder here)

## Tests
`./mvnw test`

## Known limitations / future work
- Rate limit buckets are in memory (reset on restart)
- Not deployed yet