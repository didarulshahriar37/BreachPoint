from fastapi import FastAPI

app = FastAPI(
    title="BreachPoint API",
    description="Security Assessment Platform API",
    version="1.0.0"
)


@app.get("/")
def root():
    return {
        "message": "BreachPoint API is running",
        "status": "online"
    }


@app.get("/health")
def health():
    return {"status": "healthy"}