import json
from ai_detector import analyze_with_gemini
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from forensics import analyze_forensics
from pydantic import BaseModel

app = FastAPI(title="PRISHA AI Mail Detection")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


class EmailInput(BaseModel):
  raw_email: str


@app.post("/scan")
def scan_email(data: EmailInput):
  try:
    forensics = analyze_forensics(data.raw_email)
    ai_raw = analyze_with_gemini(forensics)
    return {"forensics": forensics, "ai_verdict": json.loads(ai_raw)}
  except Exception as e:
    return {"error": str(e)}