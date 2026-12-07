from flask import Flask, render_template, request, send_file, session, redirect, url_for, flash
from urllib.parse import urlparse, urljoin
import socket, ipaddress, ssl, requests, json, io, csv
from datetime import datetime, timezone
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import mm

app = Flask(__name__)
app.secret_key = "change-this-demo-secret-before-deployment"
app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024
TIMEOUT = 8
MAX_BYTES = 500_000
USER_AGENT = "EduSafe-WebAudit/1.0 (authorized passive assessment)"

SECURITY_HEADERS = {
    "Strict-Transport-Security": ("HSTS", "Helps enforce HTTPS for future visits."),
    "Content-Security-Policy": ("CSP", "Restricts the sources from which a browser may load content."),
    "X-Content-Type-Options": ("MIME sniffing protection", "Reduces MIME-type sniffing risks."),
    "X-Frame-Options": ("Clickjacking protection", "Controls whether the page may be framed."),
    "Referrer-Policy": ("Referrer policy", "Controls how much referrer information is sent."),
    "Permissions-Policy": ("Browser permissions policy", "Restricts access to selected browser features.")
}

def validate_target(raw):
    """Allow only public HTTP(S) hosts on standard ports; block private/reserved IPs."""
    raw = (raw or "").strip()
    if not raw:
        raise ValueError("Enter a website URL.")
    if "://" not in raw:
        raw = "https://" + raw
    p = urlparse(raw)
    if p.scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are supported.")
    if not p.hostname or p.username or p.password:
        raise ValueError("Invalid URL or embedded credentials are not allowed.")
    if p.port and p.port not in (80, 443):
        raise ValueError("Only standard web ports 80 and 443 are allowed.")
    host = p.hostname.rstrip(".").lower()
    if host in ("localhost",) or host.endswith(".localhost") or host.endswith(".local"):
        raise ValueError("Local and private network targets are blocked.")
    try:
        addresses = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise ValueError("The hostname could not be resolved.")
    ips = {item[4][0] for item in addresses}
    if not ips:
        raise ValueError("No address records were found.")
    for value in ips:
        ip = ipaddress.ip_address(value)
        if not ip.is_global:
            raise ValueError("Private, loopback, link-local and reserved IP targets are blocked.")
    return p, host

def safe_get(url):
    # Redirects are handled manually so each destination is validated.
    current = url
    for _ in range(4):
        p, _ = validate_target(current)
        r = requests.get(current, timeout=TIMEOUT, allow_redirects=False,
                         stream=True, headers={"User-Agent": USER_AGENT},
                         verify=True)
        if r.is_redirect or r.is_permanent_redirect:
            location = r.headers.get("Location")
            r.close()
            if not location:
                return None
            current = urljoin(current, location)
            continue
        content = b""
        for chunk in r.iter_content(8192):
            content += chunk
            if len(content) > MAX_BYTES:
                r.close()
                raise ValueError("Response exceeded the 500 KB safety limit.")
        r._content = content
        return r
    raise ValueError("Too many redirects.")

def tls_check(host, port=443):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                return {"ok": True, "version": tls.version(),
                        "expires": cert.get("notAfter", "Not provided")}
    except Exception as exc:
        return {"ok": False, "version": "Unavailable", "expires": str(exc)[:140]}

def analyze(url):
    parsed, host = validate_target(url)
    response = safe_get(url)
    if response is None:
        raise ValueError("The server did not return a usable response.")
    headers = response.headers
    final_url = response.url
    findings = []
    score = 100

    for header, (label, detail) in SECURITY_HEADERS.items():
        present = header in headers
        severity = "Info" if present else ("High" if header == "Content-Security-Policy" else "Medium")
        findings.append({"check": label, "status": "Present" if present else "Missing",
                         "severity": severity, "detail": detail})
        if not present:
            score -= 15 if header == "Content-Security-Policy" else 8

    is_https = urlparse(final_url).scheme == "https"
    findings.append({"check": "HTTPS transport", "status": "Enabled" if is_https else "Not enabled",
                     "severity": "Info" if is_https else "High",
                     "detail": "The final page uses HTTPS." if is_https else "The final page is served over HTTP."})
    if not is_https: score -= 20

    cookies = response.cookies
    cookie_issues = []
    for cookie in cookies:
        if not cookie.secure: cookie_issues.append(f"{cookie.name}: Secure flag missing")
        if not cookie.has_nonstandard_attr("HttpOnly"): cookie_issues.append(f"{cookie.name}: HttpOnly flag missing")
        if not cookie.has_nonstandard_attr("SameSite"): cookie_issues.append(f"{cookie.name}: SameSite attribute missing")
    findings.append({"check": "Cookie attributes",
                     "status": "Review needed" if cookie_issues else ("No cookies observed" if not cookies else "Looks good"),
                     "severity": "Medium" if cookie_issues else "Info",
                     "detail": "; ".join(cookie_issues) if cookie_issues else "No obvious cookie-attribute issue observed in the response."})
    if cookie_issues: score -= min(15, len(cookie_issues) * 3)

    server = headers.get("Server", "")
    findings.append({"check": "Server banner", "status": "Disclosed" if server else "Not disclosed",
                     "severity": "Low" if server else "Info",
                     "detail": ("Server header: " + server[:100]) if server else "No Server response header observed."})
    if server: score -= 3

    score = max(0, min(100, score))
    grade = "Good" if score >= 85 else ("Needs improvement" if score >= 65 else "At risk")
    tls = tls_check(host) if is_https else {"ok": False, "version": "N/A", "expires": "HTTPS not used"}
    return {"target": final_url, "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "status_code": response.status_code, "score": score, "grade": grade,
            "findings": findings, "tls": tls,
            "note": "Passive checks only. This report is not a penetration test or proof that a site is secure."}

@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    if request.method == "POST":
        if request.form.get("authorized") != "yes":
            flash("Confirm that you own the target or have written permission to test it.")
        else:
            try:
                result = analyze(request.form.get("target", ""))
                session["last_result"] = result
            except Exception as exc:
                flash(str(exc))
    return render_template("index.html", result=result)

@app.route("/demo")
def demo():
    result = {"target":"https://demo.example.org/", "scanned_at":datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
              "status_code":200, "score":74, "grade":"Needs improvement",
              "tls":{"ok":True,"version":"TLSv1.3","expires":"Demo certificate date"},
              "findings":[
                {"check":"HSTS","status":"Present","severity":"Info","detail":"Helps enforce HTTPS for future visits."},
                {"check":"Content Security Policy","status":"Missing","severity":"High","detail":"Consider a restrictive Content-Security-Policy."},
                {"check":"MIME sniffing protection","status":"Present","severity":"Info","detail":"X-Content-Type-Options was observed."},
                {"check":"Clickjacking protection","status":"Missing","severity":"Medium","detail":"Consider X-Frame-Options or CSP frame-ancestors."},
                {"check":"Referrer policy","status":"Present","severity":"Info","detail":"A Referrer-Policy header was observed."},
                {"check":"Browser permissions policy","status":"Missing","severity":"Medium","detail":"Restrict browser features not needed by the application."},
                {"check":"HTTPS transport","status":"Enabled","severity":"Info","detail":"The final page uses HTTPS."},
                {"check":"Cookie attributes","status":"Review needed","severity":"Medium","detail":"Demo finding: review Secure, HttpOnly and SameSite attributes."},
                {"check":"Server banner","status":"Disclosed","severity":"Low","detail":"Demo server header disclosure."}],
              "note":"Illustrative demo data only; no network request was made."}
    session["last_result"] = result
    return render_template("index.html", result=result)

@app.route("/report.pdf")
def report_pdf():
    data = session.get("last_result")
    if not data:
        flash("Run a scan or open the demo before downloading a report.")
        return redirect(url_for("index"))
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, rightMargin=18*mm, leftMargin=18*mm, topMargin=16*mm, bottomMargin=16*mm)
    styles = getSampleStyleSheet()
    story = [Paragraph("Web Application Security Assessment", styles["Title"]),
             Spacer(1, 8), Paragraph("Target: " + data["target"], styles["Normal"]),
             Paragraph("Scanned: " + data["scanned_at"], styles["Normal"]),
             Paragraph(f"HTTP status: {data['status_code']} | Score: {data['score']}/100 | Rating: {data['grade']}", styles["Normal"]),
             Spacer(1, 12)]
    rows = [["Check", "Status", "Severity", "Observation"]]
    for f in data["findings"]:
        rows.append([f["check"], f["status"], f["severity"], f["detail"]])
    table = Table(rows, colWidths=[36*mm, 29*mm, 22*mm, 90*mm], repeatRows=1)
    table.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#23395d")),
                               ("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),0.4,colors.grey),
                               ("VALIGN",(0,0),(-1,-1),"TOP"),("FONTSIZE",(0,0),(-1,-1),7),
                               ("ROWBACKGROUNDS",(0,1),(-1,-1),[colors.white,colors.HexColor("#f1f4f8")]),
                               ("PADDING",(0,0),(-1,-1),5)]))
    story += [table, Spacer(1, 12), Paragraph("TLS: " + str(data["tls"]), styles["BodyText"]),
              Spacer(1, 8), Paragraph(data["note"], styles["Italic"]),
              Paragraph("Scope: Passive HTTP response, header, cookie and TLS observations only. Verify findings manually. Do not treat this result as a guarantee of security.", styles["BodyText"])]
    doc.build(story)
    buffer.seek(0)
    return send_file(buffer, as_attachment=True, download_name="security-assessment.pdf", mimetype="application/pdf")

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
