import requests
import csv
from datetime import datetime

REPOS = {
    "sql_injection": [
        "https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/SQL%20Injection/Intruder/Auth_Bypass.txt"
    ],
    "xss": [
        "https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/refs/heads/master/XSS%20Injection/Intruders/xss_alert_identifiable.txt"
    ]
}
def fetch_payloads(url):
    try:
        response = requests.get(url, timeout=10)
        if response.status_code == 200:
            print(f"done")
            return [line.strip() for line in response.text.splitlines() if line.strip()]
        else:
            print(f"done")
            return []
    except requests.RequestException as e:
        print(f"fail{url}: {e}")
        return []


def payload_to_http_request(payload, attack_type):
    if attack_type == "sql_injection":
        return f"GET /login?user={payload}"
    elif attack_type == "xss":
        return f"POST /comment?text={payload}"
    return payload


def update_csv():
    all_requests = []
    
    for attack_type, urls in REPOS.items():
        for url in urls:
            payloads = fetch_payloads(url)
            if not payloads:
                print(f"no data recived from : {url} !")
                continue
            for payload in payloads[:1000]:  
                http_request = payload_to_http_request(payload, attack_type)
                label = 1 if attack_type == "sql_injection" else 2 
                all_requests.append([http_request, label])
    filename = f"e:/Ai-test/xss-sqli.csv"
    try:
        with open(filename, 'w', newline='', encoding='utf-8') as file:
            writer = csv.writer(file)
            writer.writerow(["request", "label"])
            writer.writerows(all_requests)
        print(f" {filename} with {len(all_requests)} created!")
    except PermissionError:
        print("can not to do!!")
        return
if __name__ == "__main__":
    update_csv()