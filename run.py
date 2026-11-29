import os
from dotenv import load_dotenv

load_dotenv()

from app import app
from waitress import serve

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    print(f"HAMID running on port {port}")
    serve(
        app,
        host="0.0.0.0",
        port=port,
        threads=8,
        max_request_body_size=1024 * 1024 * 1024
    )
