from fastapi import FastAPI

app = FastAPI()


@app.get("/document-status")
def document_status():
    return {"status": "ready"}
