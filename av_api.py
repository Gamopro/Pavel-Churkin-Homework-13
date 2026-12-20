# Домашнее задание 13. Запрос к API антивируса и вывод JSON-ответа
#
# Как запустить:
# 1. Установить библиотеку: pip install requests  (json входит в стандартную библиотеку Python)
# 2. В отдельном окне терминала запустить mock-сервер:  python mock_server.py
# 3. Задать переменную окружения с API-ключом:
#       Windows (cmd):        set API_KEY=test-key-123
#       Windows (PowerShell): $env:API_KEY="test-key-123"
#       Linux / macOS:        export API_KEY=test-key-123
# 4. Запустить скрипт:  python av_api.py
#
# Переменные окружения:
#   API_KEY  - ключ для авторизации (обязательно)
#   API_URL  - адрес API, по умолчанию mock-сервер http://127.0.0.1:8000/api/v3
#              (для настоящего VirusTotal: https://www.virustotal.com/api/v3 и свой ключ)
#   ANALYSIS_ID - id анализа, статус которого запрашиваем

import os
import json
import requests

API_KEY = os.getenv("API_KEY")
API_URL = os.getenv("API_URL", "http://127.0.0.1:8000/api/v3")
ANALYSIS_ID = os.getenv("ANALYSIS_ID", "NjY0MjRlOTFjMDIyYTkyNWM0NjU2NWQzYWNlMzFmZmI6MTcwMjk5ODQwMA==")

if not API_KEY:
    print("Не задан API-ключ: установите переменную окружения API_KEY")
    exit(1)

# авторизация - ключ передаём в заголовке x-apikey
headers = {"x-apikey": API_KEY}
url = f"{API_URL}/analyses/{ANALYSIS_ID}"

print(f"Запрос: GET {url}")
response = requests.get(url, headers=headers, timeout=10)
print("Код ответа:", response.status_code)

data = response.json()

if response.status_code != 200:
    print("Ошибка:", data["error"]["message"])
    exit(1)

# выводим весь JSON-ответ
print(json.dumps(data, indent=2, ensure_ascii=False))

# и коротко статус сканирования
attr = data["data"]["attributes"]
print("\nСтатус сканирования:", attr["status"])
print("Результаты:", attr["stats"])
for av, res in attr["results"].items():
    if res["category"] in ("malicious", "suspicious"):
        print(f"  {av}: {res['result']}")

# сохраняем ответ в файл
with open("response.json", "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2, ensure_ascii=False)
print("\nОтвет сохранён в response.json")
