# SecureAuth – Authentication & Threat Monitoring System

## Overview

SecureAuth is a cybersecurity portfolio project inspired by the User Authentication and Log Monitoring task completed during my internship at Avanzo Cyber Institute.

The system provides user authentication, secure password storage, security event monitoring, suspicious login detection, and an administrator dashboard.

## Features

- User registration and authentication
- Salted scrypt password hashing
- Session-based authentication
- Role-Based Access Control (RBAC)
- Successful and failed login monitoring
- Suspicious activity detection
- Request rate limiting
- Administrator security dashboard
- SQLite database integration

## Technology Stack

| Technology | Purpose |
|---|---|
| HTML5 | Frontend |
| CSS3 | User interface |
| JavaScript | Application logic |
| Node.js | Backend runtime |
| Express.js | REST API |
| SQLite | Database |
| Node Crypto | Password hashing |

## Screenshots

### Login Page

![Login](screenshots/01-login.png)

### User Dashboard

![User Dashboard](screenshots/02-user-dashboard.png)

### Admin Dashboard

![Admin Dashboard](screenshots/03-admin-dashboard.png)

### Threat Detection

![Threat Detection](screenshots/04-threat-detection.png)

### Security Event Logs

![Security Logs](screenshots/05-security-logs.png)

## Installation

1. Install Node.js 22.13 or a newer supported version.
2. Clone the repository.
3. Install dependencies using `npm install`.
4. Copy `.env.example` to `.env`.
5. Configure a randomly generated session secret and a unique demo administrator password.
6. Set `PORT=5000`.
7. Start the application using `npm start`.
8. Open http://127.0.0.1:5000 in your browser.

The administrator username is `admin`. Its password is initialized during the first database creation.

## Learning Outcomes

- Secure authentication implementation
- Cybersecurity event monitoring
- Threat identification
- Backend development
- Database management
- Security dashboard development

## Internship Background

- Organization: Avanzo Cyber Institute
- Domain: Cybersecurity
- Duration: December 29, 2025 – January 29, 2026

This project is a reconstructed and enhanced portfolio implementation based on my internship learning.

## Disclaimer

This application is intended for local educational and cybersecurity learning purposes. It is not production-ready. Security alerts are rule-based indicators and do not prove an attack.

## License

MIT License