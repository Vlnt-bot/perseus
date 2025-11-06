import os
import multiprocessing

bind = f"0.0.0.0:{os.getenv('PORT', 8000)}"
workers = int(os.getenv("GUNICORN_WORKERS", multiprocessing.cpu_count() * 2 + 1))
worker_class = "uvicorn.workers.UvicornWorker"
timeout = 120
keepalive = 5
accesslog = "-"
errorlog = "-"
loglevel = os.getenv("LOG_LEVEL", "info")
forwarded_allow_ips = "*"
proxy_protocol = True
preload_app = False
