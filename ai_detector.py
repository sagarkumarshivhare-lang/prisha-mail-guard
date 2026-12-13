import json
from google import genai
from pydantic import BaseModel


class ThreatReport(BaseModel):
  risk_score: int
  verdict: str
  red_flags: list[str]
  explanation: str


client = genai.Client()


def fallback_forensic_scan(forensic_data: dict) -> str:
  score = 10
  flags = []
  text = (
      forensic_data["subject"] + " " + forensic_data["body_preview"]
  ).lower()

  if not forensic_data["has_valid_mx"]:
    score += 35
    flags.append("Sender domain ka valid MX record nahi mila")

  danger_words = [
      "urgent",
      "suspended",
      "verify your password",
      "click here",
      "lottery",
      "winner",
      "account blocked",
  ]
  for word in danger_words:
    if word in text:
      score += 20
      flags.append(f"Suspicious keyword mila: '{word}'")

  score = min(score, 95)
  verdict = (
      "PHISHING" if score >= 60 else ("SUSPICIOUS" if score >= 35 else "SAFE")
  )
  explanation = (
      "Local Forensic Engine Scan (Gemini daily quota limit reached): "
      + (
          ", ".join(flags)
          if flags
          else "Sender domain verified hai aur koi phishing pattern nahi mila."
      )
  )

  return json.dumps({
      "risk_score": score,
      "verdict": verdict,
      "red_flags": flags,
      "explanation": explanation,
  })


def analyze_with_gemini(forensic_data: dict) -> str:
  prompt = f"""
    Tum ek Cybersecurity Email Forensic Analyst ho. Niche diye gaye email ke forensic metadata aur content ko analyze karo.

    Forensic Data:
    - Sender: {forensic_data['sender']}
    - Subject: {forensic_data['subject']}
    - Valid MX Record: {forensic_data['has_valid_mx']}
    - Auth Status: {forensic_data['auth_status']}
    - Origin IP Info: {forensic_data['origin_ip']}
    - URLs Found: {forensic_data['extracted_urls']}

    Email Body:
    {forensic_data['body_preview']}
    """

  for model_name in ["gemini-3.8-flash", "gemini-3.8-flash-lite"]:
    try:
      response = client.models.generate_content(
          model=model_name,
          contents=prompt,
          config={
              "response_mime_type": "application/json",
              "response_schema": ThreatReport,
          },
      )
      return response.text
    except Exception as e:
      if "429" in str(e) or "RESOURCE_EXHAUSTED" in str(e):
        continue
      return fallback_forensic_scan(forensic_data)

  return fallback_forensic_scan(forensic_data)