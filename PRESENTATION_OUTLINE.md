# Presentation: EduSafe Web Application Vulnerability Scanner

## Slide 1 – Title
EduSafe – Web Application Vulnerability Scanner  
Ethical Hacking Internship Project  
Student: [Your Name] | Roll No: [Your Roll Number] | College: [College Name]

## Slide 2 – Introduction
- Web applications need secure transport and browser-side protections.
- Misconfiguration can increase security exposure.
- EduSafe provides beginner-friendly passive assessment.

## Slide 3 – Problem Statement
- Manual checks are inconsistent.
- Students need a repeatable, understandable report.
- Intrusive testing is inappropriate without a formal scope.

## Slide 4 – Objectives
- Inspect common security headers.
- Observe HTTPS/TLS.
- Review cookie attributes.
- Note server-banner disclosure.
- Display findings and export a PDF.

## Slide 5 – Technology Stack
Python, Flask, Requests, HTML, CSS, JavaScript, ReportLab, Termux and Chrome.

## Slide 6 – Architecture
Mobile browser → Flask dashboard → URL validation → passive HTTP/TLS checks → findings/scoring → PDF report.

## Slide 7 – Security Checks
HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, HTTPS, cookie flags and Server header.

## Slide 8 – Implementation
- Android setup using Termux.
- Install Python dependencies.
- Start Flask server.
- Open 127.0.0.1:5000 in mobile browser.
- Use demo mode or a website with written authorization.

## Slide 9 – Demonstration
Insert genuine screenshots:
1. Dashboard home screen.
2. Demo findings table.
3. PDF report opened on phone.
4. Validation warning for an unauthorized or blocked target.

## Slide 10 – Testing and Results
Describe tests actually performed. Separate demo data from real scan results. Record device, date, authorized scope and observations.

## Slide 11 – Limitations and Future Scope
- Initial response only; no authenticated crawling or exploitation.
- Score is educational, not CVSS.
- Future: audit history, JSON/CSV, approved OWASP ZAP integration.

## Slide 12 – Conclusion and References
EduSafe illustrates responsible passive web security assessment.  
References: OWASP Secure Headers, OWASP WSTG, Flask, Requests and Python SSL documentation.
