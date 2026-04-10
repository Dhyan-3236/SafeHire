"""
SafeHire — FastAPI Server
Run: uvicorn app:app --reload

API key is set SERVER-SIDE only via environment variable:
  Windows:   set GEMINI_API_KEY=AIza...
  Mac/Linux: export GEMINI_API_KEY=AIza...

Users never see or touch the key.
"""

import os
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel
from analyzer import analyze

app = FastAPI(
    title="SafeHire — Recruitment Scam Detector",
    description="AI-powered scam detection. API key configured server-side only.",
    version="2.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Key lives here on the server — never sent to or from the browser
_GEMINI_KEY = os.environ.get("GEMINI_API_KEY")


class AnalyzeRequest(BaseModel):
    email_text: str = ""
    url: str = ""
    # No gemini_api_key field — users cannot pass or see the key

    class Config:
        json_schema_extra = {
            "example": {
                "email_text": "Urgent! Pay registration fee Rs 2000. WhatsApp interview only.",
                "url": "https://amazon-jobs-hiring.com"
            }
        }


UI_FILE = "safehire.html" if os.path.exists("safehire.html") else "index.html"


@app.get("/")
def serve_ui():
    if os.path.exists(UI_FILE):
        return FileResponse(UI_FILE)
    return JSONResponse({"message": "SafeHire API — POST to /analyze"})


@app.get("/health")
def health():
    """
    Returns whether Gemini AI is configured.
    Returns True/False — never returns the key itself.
    """
    return {
        "status":            "ok",
        "version":           "2.0.0",
        "gemini_configured": bool(_GEMINI_KEY),  # True/False only, never the key
    }


@app.post("/analyze")
def analyze_email(req: AnalyzeRequest):
    if not req.email_text.strip() and not req.url.strip():
        raise HTTPException(status_code=400, detail="Provide email_text or url")
    try:
        return analyze(
            email_text=req.email_text or None,
            url=req.url or None,
            gemini_api_key=_GEMINI_KEY,   # injected server-side, invisible to user
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
