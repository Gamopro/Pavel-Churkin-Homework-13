# Mock-сервер, имитирующий API антивируса (в формате VirusTotal API v3)
# Запуск: python mock_server.py
# Сервер слушает http://127.0.0.1:8000 и принимает только запросы с заголовком
# x-apikey, равным ключу из переменной окружения API_KEY (по умолчанию test-key-123)

import os
import json
from http.server import BaseHTTPRequestHandler, HTTPServer

API_KEY = os.getenv("API_KEY", "test-key-123")

# "результат сканирования" файла
SCAN_RESULT = {
    "data": {
        "type": "analysis",
        "id": "NjY0MjRlOTFjMDIyYTkyNWM0NjU2NWQzYWNlMzFmZmI6MTcwMjk5ODQwMA==",
        "attributes": {
            "status": "completed",
            "date": 1766217600,
            "stats": {"malicious": 2, "suspicious": 1, "undetected": 60, "harmless": 0, "timeout": 0},
            "results": {
                "Kaspersky": {"category": "malicious", "result": "HEUR:Trojan.Win32.Generic"},
                "DrWeb": {"category": "malicious", "result": "Trojan.Siggen.12345"},
                "ESET-NOD32": {"category": "suspicious", "result": "a variant of Win32/Agent"},
                "Microsoft": {"category": "undetected", "result": None},
            },
        },
    },
    "meta": {"file_info": {"sha256": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "size": 68}},
}


class Handler(BaseHTTPRequestHandler):
    def send_json(self, code, data):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        # авторизация по ключу
        if self.headers.get("x-apikey") != API_KEY:
            self.send_json(401, {"error": {"code": "WrongCredentialsError", "message": "Wrong API key"}})
            return
        if self.path.startswith("/api/v3/analyses/"):
            self.send_json(200, SCAN_RESULT)
        else:
            self.send_json(404, {"error": {"code": "NotFoundError", "message": "Not found"}})


if __name__ == "__main__":
    print("Mock API запущен на http://127.0.0.1:8000")
    HTTPServer(("127.0.0.1", 8000), Handler).serve_forever()
