import re
import requests
import dns.resolver
from email import policy
from email.parser import Parser


def analyze_forensics(raw_email: str) -> dict:
  msg = Parser(policy=policy.default).parsestr(raw_email)

  sender = msg.get("From", "Unknown")
  subject = msg.get("Subject", "No Subject")
  auth_results = msg.get("Authentication-Results", "")
  received_headers = msg.get_all("Received", [])

  # 1. SPF, DKIM, DMARC check
  auth_status = {
      "spf": "pass" if "spf=pass" in auth_results.lower() else "fail/missing",
      "dkim": "pass" if "dkim=pass" in auth_results.lower() else "fail/missing",
      "dmarc": (
          "pass" if "dmarc=pass" in auth_results.lower() else "fail/missing"
      ),
  }

 # 2. Sender domain aur MX record verification (Fast 1.5s timeout)
  domain_match = re.search(r"@([a-zA-Z0-9.-]+)", sender)
  domain = domain_match.group(1) if domain_match else None
  has_mx = False
  if domain:
    try:
      resolver = dns.resolver.Resolver()
      resolver.lifetime = 1.5
      resolver.resolve(domain, "MX")
      has_mx = True
    except Exception:
      has_mx = False

  # 3. Sender IP extraction aur Geolocation
  ip_info = {"ip": "Not found", "country": "Unknown", "isp": "Unknown"}
  for header in reversed(received_headers):
    ip_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", header)
    if ip_match and not ip_match.group(0).startswith(
        ("10.", "192.168.", "127.")
    ):
      ip = ip_match.group(0)
      try:
        geo = requests.get(f"http://ip-api.com/json/{ip}", timeout=3).json()
        ip_info = {
            "ip": ip,
            "country": geo.get("country", "Unknown"),
            "isp": geo.get("isp", "Unknown"),
        }
      except Exception:
        ip_info["ip"] = ip
      break

  # 4. Body aur URLs extraction
  body_part = msg.get_body(preferencelist=("plain", "html"))
  body = body_part.get_content() if body_part else raw_email
  urls = re.findall(r"https?://[^\s<>\"']+", body)

  return {
      "sender": sender,
      "subject": subject,
      "domain": domain,
      "has_valid_mx": has_mx,
      "auth_status": auth_status,
      "origin_ip": ip_info,
      "extracted_urls": list(set(urls)),
      "body_preview": body[:1500],
  }