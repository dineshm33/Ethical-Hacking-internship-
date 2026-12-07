# EduSafe Web Application Vulnerability Scanner

Advanced-level educational project for authorized, passive assessment of public web applications.

## Important safety boundary
Use only websites you own or have explicit written permission to assess. This tool performs **passive checks only**: HTTP security headers, HTTPS, cookie attributes, and a basic Server header observation. It does not exploit vulnerabilities, brute-force credentials, crawl pages, run payloads, or scan ports. Private/reserved IPs, localhost, non-standard ports, and unsafe redirects are blocked. A clean result does not prove a website is secure.

## Features
- Flask responsive dashboard
- HTTPS and TLS certificate observation
- Six common security response-header checks
- Cookie Secure / HttpOnly / SameSite review
- Basic server-banner disclosure observation
- Risk indicator and PDF report
- Built-in demo mode with sample data (no network request)

## Run on Android using Termux
1. Install Termux from its official F-Droid/GitHub distribution.
2. Open Termux and run:
   ```bash
   pkg update && pkg upgrade -y
   pkg install python unzip -y
   ```
3. Copy `edusafe_scanner.zip` to your phone's Download folder.
4. In Termux:
   ```bash
   termux-setup-storage
   cd ~/storage/downloads
   unzip edusafe_scanner.zip
   cd ethical_hacking_web_scanner
   pip install -r requirements.txt
   python app.py
   ```
5. Keep Termux open. Open Chrome on the same phone and visit:
   `http://127.0.0.1:5000`
6. Tap **View sample demo** first. Then test only a domain you control and have permission to assess.
7. Download the PDF report from the results screen.

If ReportLab or a dependency fails to install on your Android device, use the demo screen and export screenshots; run the same project in a free Python cloud IDE such as Replit where supported.

## Files
- `app.py` — Flask application and passive checks
- `templates/index.html` — dashboard
- `static/style.css` — responsive dark UI
- `requirements.txt` — dependencies
- `PROJECT_REPORT.md` — report content
- `PRESENTATION_OUTLINE.md` — slide-by-slide PPT content

## Limitations
- A scanner can only observe the response it receives; authentication-protected routes are not assessed.
- Cookie checks cover cookies returned by the initial response only.
- TLS certificate expiry is displayed as raw certificate metadata; manual validation is recommended.
- The score is a simple educational indicator, not CVSS and not a formal security rating.
- This is not a replacement for OWASP ZAP, a professional penetration test, or a secure code review.

## Ethical and legal checklist
- Obtain written authorization and define scope.
- Use low request volume; this project makes one page request and one TLS handshake.
- Do not test payment, personal-data, or production-critical flows without a signed scope.
- Stop immediately if the site owner requests it.
- Store reports securely and redact sensitive information before sharing.
