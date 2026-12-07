# WEB APPLICATION SECURITY ASSESSMENT TOOL
## Internship Project Report

**Project domain:** Ethical Hacking and Cybersecurity  
**Project title:** EduSafe – Web Application Vulnerability Scanner  
**Technology stack:** Python, Flask, Requests, HTML, CSS, JavaScript, SQLite-ready session reporting, ReportLab  
**Project type:** Advanced educational prototype using passive security assessment

## Abstract
Web applications are exposed to risks arising from insecure transport, missing browser security headers, unsafe cookie configuration and unnecessary information disclosure. EduSafe is an educational web application assessment tool that performs a limited set of passive checks against an authorized public website. It presents observations in a responsive dashboard and generates a PDF report. The project is intentionally non-invasive: it does not exploit weaknesses, brute-force credentials, inject payloads, crawl a target or scan ports. Its purpose is to help students understand defensive web security controls and communicate findings responsibly.

## 1. Introduction
Web applications are commonly used for communication, education, banking, shopping and business operations. Security misconfigurations can increase exposure to attacks such as clickjacking, content injection, session theft and downgrade risks. A basic assessment of HTTP response headers, HTTPS and cookie attributes is a useful starting point for defensive security learning.

## 2. Problem Statement
Manual inspection of web security configuration can be inconsistent for beginners. Students need a simple tool that organizes common observations, explains why each control matters and produces a repeatable report without performing intrusive tests.

## 3. Objectives
1. Build a mobile-friendly dashboard for authorized web security checks.
2. Inspect selected HTTP response security headers.
3. Observe HTTPS use and TLS connection metadata.
4. Review cookie security attributes visible in the initial response.
5. Identify whether the Server response header is disclosed.
6. Present findings with severity labels and an educational score.
7. Export the results as a PDF report.
8. Enforce a clear authorization requirement and block private/reserved targets.

## 4. Scope and Ethical Boundaries
The prototype is limited to passive checks on a single supplied URL. It makes a bounded HTTP request and, for HTTPS, a TLS handshake. It does not perform exploitation, fuzzing, brute force, directory discovery, crawling, port scanning or data extraction. Only systems owned by the student or covered by explicit written authorization may be tested. The tool blocks localhost, private/reserved IP ranges and non-standard ports.

## 5. System Requirements
**Hardware:** Android phone capable of running Termux; internet connection for dependency installation and authorized public-domain checks.  
**Software:** Termux, Python 3, Flask, Requests, ReportLab, Chrome or another mobile browser.  
**Development:** Python, HTML5, CSS3 and a mobile browser.

## 6. System Architecture
The user enters an authorized URL through the mobile dashboard. Flask validates the URL and resolves the hostname. The scanner performs limited HTTP and TLS observations. The analysis module compares the response with a small set of defensive configuration expectations. The dashboard displays the findings, and the report module creates a downloadable PDF.

## 7. Modules
- **Input and authorization module:** accepts the URL and requires the user to confirm permission.
- **Target validation module:** permits HTTP/HTTPS on standard ports and rejects private/reserved destinations.
- **HTTP header assessment:** checks HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy and Permissions-Policy.
- **HTTPS/TLS module:** observes HTTPS use, negotiated TLS version and certificate expiry metadata.
- **Cookie review module:** checks Secure, HttpOnly and SameSite attributes on cookies visible in the initial response.
- **Information disclosure module:** notes whether a Server header is present.
- **Scoring and reporting module:** produces a simple educational indicator and PDF summary.

## 8. Implementation
The backend is implemented in Python using Flask. The Requests library performs a bounded HTTP request with certificate verification enabled. Redirects are processed manually and revalidated to reduce server-side request forgery risk. The user interface is built using HTML and responsive CSS. ReportLab creates the PDF report. A built-in demo route supplies illustrative sample findings without contacting an external host.

## 9. Testing Plan
1. Open the application and verify the dashboard loads.
2. Open `/demo` and verify sample findings display.
3. Download the demo PDF and verify the table is readable.
4. Submit an empty URL and verify validation feedback.
5. Submit a URL without authorization confirmation and verify the scan is blocked.
6. Verify localhost/private targets and non-standard ports are rejected.
7. On an authorized public test domain, verify response headers and HTTPS observations.
8. Confirm the PDF report identifies the target, scan time, score and limitations.

## 10. Results and Discussion
The expected result is a mobile-accessible dashboard that organizes a limited set of defensive configuration observations and creates a report. Actual findings depend on the authorized website's response at the time of testing. The demo mode is provided for presentation when no authorized target is available. No real scan result should be claimed unless the student has performed and documented that scan.

## 11. Limitations
The tool assesses only the initial response and does not authenticate, crawl, inspect application source code or validate business logic. A missing header is not automatically proof of an exploitable vulnerability. The score is a teaching aid, not CVSS. Cookie visibility depends on the response and library behavior. Manual verification and a broader assessment are required for real security conclusions.

## 12. Future Enhancements
- Add an explicit authorized-scope allowlist and audit log.
- Add scheduled rechecks for owned domains.
- Add downloadable JSON/CSV output.
- Add authenticated checks in a controlled staging environment.
- Integrate OWASP ZAP baseline reports for approved test applications.
- Add remediation guidance mapped to OWASP guidance.
- Add database-backed scan history and user authentication.

## 13. Conclusion
EduSafe demonstrates how basic defensive web security observations can be automated and presented clearly. The project combines URL validation, HTTP security-header inspection, HTTPS/TLS observation, cookie-attribute review and PDF reporting in a mobile-friendly application. It emphasizes authorization, safe testing boundaries and responsible communication of results. The prototype is suitable as an educational internship demonstration, while clearly stating that it is not a complete penetration-testing product.

## References
1. OWASP Secure Headers Project: https://owasp.org/www-project-secure-headers/
2. OWASP Web Security Testing Guide: https://owasp.org/www-project-web-security-testing-guide/
3. Flask Documentation: https://flask.palletsprojects.com/
4. Python Requests Documentation: https://requests.readthedocs.io/
5. Python SSL Documentation: https://docs.python.org/3/library/ssl.html
6. ReportLab Documentation: https://www.reportlab.com/docs/reportlab-userguide.pdf

**Student note:** Add your name, roll number, college, internship organization, mentor, actual test date, and screenshots before final submission. Do not invent scan results or authorization.
