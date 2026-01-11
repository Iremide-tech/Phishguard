from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from scanner.risk_engine import calculate_verdict

app = FastAPI(title="PhishGuard API", version="1.0.0")

class ScanRequest(BaseModel):
    url: str

class ScanResponse(BaseModel):
    verdict: str
    score: int
    reasons: list[str]

@app.get("/")
def read_root():
    return {"message": "PhishGuard API is running. Use /scan (POST) to analyze a URL."}

@app.post("/scan", response_model=ScanResponse)
def scan_url(request: ScanRequest):
    if not request.url:
        raise HTTPException(status_code=400, detail="URL is required")
    
    try:
        result = calculate_verdict(request.url, api_keys={})
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Scan failed: {str(e)}")
