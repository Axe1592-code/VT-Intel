#!/usr/bin/env python3
"""
VT-Intel — инструмент для проверки репутации IP-адресов через API VirusTotal

Позволяет быстро получить сводку по IP: количество детектов, страну, владельца AS
Поддерживает работу с реальным API (при наличии ключа) и MOCK-режим для тестов

Использование:
    python vt_intel.py 8.8.8.8

Переменные окружения:
    VT_API_KEY — API-ключ VirusTotal (обязателен для боевого режима)
                 Если не задан, используется MOCK-режим
"""

import os
import sys
import json
import random
import argparse
import requests

API_KEY = os.getenv("VT_API_KEY", "")
VT_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"


def mock_response(ip: str) -> dict:
    """Имитация ответа VirusTotal для тестирования без ключа."""
    return {
        "data": {
            "id": ip,
            "type": "ip_address",
            "attributes": {
                "last_analysis_stats": {
                    "malicious": random.randint(0, 15),
                    "suspicious": random.randint(0, 5),
                    "harmless": random.randint(50, 80),
                    "undetected": 10,
                },
                "country": random.choice(["US", "RU", "DE", "NL"]),
                "as_owner": random.choice(["Cloudflare", "Google", "DigitalOcean", "Hetzner"]),
            },
        }
    }


def get_report(ip: str) -> dict:
    """Запрашивает отчёт по IP у VirusTotal."""
    if not API_KEY:
        print("[!] API-ключ не задан. Используется MOCK-режим.")
        return mock_response(ip)

    headers = {"x-apikey": API_KEY}
    try:
        resp = requests.get(VT_URL.format(ip=ip), headers=headers, timeout=15)
        resp.raise_for_status()
        return resp.json()
    except requests.exceptions.HTTPError as e:
        print(f"[!] Ошибка HTTP: {e}")
        sys.exit(1)
    except requests.exceptions.RequestException as e:
        print(f"[!] Ошибка запроса: {e}")
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description="VT-Intel — проверка IP через VirusTotal")
    parser.add_argument("ip", help="IP-адрес для проверки")
    parser.add_argument("-o", "--output", help="Сохранить JSON в файл")
    args = parser.parse_args()

    print(f"[*] Проверка IP: {args.ip}")
    result = get_report(args.ip)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=4, ensure_ascii=False)
        print(f"[+] JSON сохранён: {args.output}")
    else:
        print("\n[+] JSON-ответ от VirusTotal:")
        print(json.dumps(result, indent=4, ensure_ascii=False))

    attrs = result.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    print("\n[+] Краткий статус:")
    print(f"    Malicious: {stats.get('malicious', 'N/A')}")
    print(f"    Suspicious: {stats.get('suspicious', 'N/A')}")
    print(f"    Harmless: {stats.get('harmless', 'N/A')}")
    print(f"    Country: {attrs.get('country', 'N/A')}")
    print(f"    AS Owner: {attrs.get('as_owner', 'N/A')}")


if __name__ == "__main__":
    main()