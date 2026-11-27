import re
from urllib.parse import urlparse


class ScanResult:
    def __init__(self, target_type, target_value, risk_level, score, reasons):
        self.target_type = target_type
        self.target_value = target_value
        self.risk_level = risk_level
        self.score = score
        self.reasons = reasons


class SecurityChecker:
    def __init__(self):
        self.common_passwords = {
            "123456", "password", "password123", "admin123",
            "qwerty", "abc123", "letmein", "welcome", "123456789"
        }
        self.risky_words = [
            "login", "verify", "update", "secure", "account",
            "bank", "free", "bonus", "signin", "wallet", "confirm"
        ]
        self.risky_tlds = {".xyz", ".top", ".click", ".gq", ".tk", ".ml", ".cf"}
        self.ip_host_regex = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
        self.domain_regex = re.compile(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")

    def check_password(self, password):
        reasons = []
        risk_points = 0

        if password.lower() in self.common_passwords:
            risk_points += 50
            reasons.append("Found in common password list")

        if len(password) < 8:
            risk_points += 25
            reasons.append("Length is less than 8 characters")
        elif len(password) < 12:
            risk_points += 10
            reasons.append("Length under 12 characters (moderate)")

        if not re.search(r"[A-Z]", password):
            risk_points += 15
            reasons.append("Missing uppercase letter (A-Z)")

        if not re.search(r"[a-z]", password):
            risk_points += 15
            reasons.append("Missing lowercase letter (a-z)")

        if not re.search(r"\d", password):
            risk_points += 15
            reasons.append("Missing digit (0-9)")

        if not re.search(r"[!@#$%^&*(),.?\":{}|<>_\-+=/\\\[\]~`]", password):
            risk_points += 20
            reasons.append("Missing special character")

        if re.search(r"(.)\1\1", password):
            risk_points += 15
            reasons.append("Contains repeated characters (like aaa or 111)")

        risk_points = min(risk_points, 100)
        strength_score = max(0, 100 - risk_points)

        if risk_points >= 60:
            risk_level = "HIGH"
        elif risk_points >= 30:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        if not reasons:
            reasons.append("Strong mix of length, cases, numbers, and symbols")

        # Mask password slightly when storing/displaying
        if len(password) <= 2:
            masked = "*" * len(password)
        else:
            masked = password[0] + ("*" * (len(password) - 2)) + password[-1]

        return ScanResult(
            target_type="PASSWORD",
            target_value=masked,
            risk_level=risk_level,
            score=strength_score,
            reasons=reasons,
        )

    def check_url(self, raw_url):
        url = raw_url.strip()
        reasons = []
        risk_points = 0

        if not url.startswith(("http://", "https://")):
            url_to_parse = "http://" + url
            risk_points += 15
            reasons.append("Missing explicit http:// or https:// scheme")
        else:
            url_to_parse = url

        parsed = urlparse(url_to_parse)
        host = parsed.hostname or ""

        if parsed.scheme != "https":
            risk_points += 25
            reasons.append("Does not use HTTPS encryption")

        if "@" in url:
            risk_points += 35
            reasons.append("Contains '@' symbol (can hide real destination)")

        if self.ip_host_regex.match(host):
            risk_points += 35
            reasons.append("Uses raw IP address instead of a domain name")

        if host and not self.domain_regex.match(host) and not self.ip_host_regex.match(host):
            risk_points += 20
            reasons.append("Domain format looks unusual")

        # Check subdomains count
        parts = host.split(".")
        if len(parts) >= 4:
            risk_points += 15
            reasons.append("Has multiple subdomains")

        # Check risky TLD
        for tld in self.risky_tlds:
            if host.lower().endswith(tld):
                risk_points += 25
                reasons.append(f"Uses high-risk top-level domain ({tld})")
                break

        # Check suspicious words in URL
        lower_url = url.lower()
        found_words = [w for w in self.risky_words if w in lower_url]
        if len(found_words) >= 2:
            risk_points += 25
            reasons.append(f"Multiple phishing-style keywords: {', '.join(found_words)}")
        elif len(found_words) == 1:
            risk_points += 10
            reasons.append(f"Contains keyword: {found_words[0]}")

        if len(url) > 75:
            risk_points += 10
            reasons.append("URL is unusually long")

        risk_points = min(risk_points, 100)

        if risk_points >= 55:
            risk_level = "HIGH"
        elif risk_points >= 25:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        if not reasons:
            reasons.append("Standard HTTPS link with no obvious red flags")

        return ScanResult(
            target_type="URL",
            target_value=url,
            risk_level=risk_level,
            score=risk_points,
            reasons=reasons,
        )