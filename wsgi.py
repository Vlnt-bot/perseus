import os
from main import app

application = app

if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("PORT", 8000))
    uvicorn.run(application, host="0.0.0.0", port=port)
