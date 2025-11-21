
import requests
import time


API_KEY = "a9e790a8168c9b1d939b24e2c6d66bac4214d526ccd80047c8db41b30c550c14"

VT_URL = "https://www.virustotal.com/api/v3/urls"


def scan_url(url: str):
    headers = {"x-apikey": API_KEY}
    data = {"url": url}

    # Submit URL for scanning
    resp = requests.post(VT_URL, headers=headers, data=data)

    if resp.status_code != 200:
        print(f"[❌] Error submitting {url}: {resp.status_code}")
        return None

    json_resp = resp.json()
    analysis_id = json_resp.get("data", {}).get("id")

    if not analysis_id:
        print(f"[❌] No analysis ID returned for {url}")
        return None

    # Check scan progress
    analysis_url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"

    print(f"[⏳] Waiting for VirusTotal scan result...")

    while True:
        a_resp = requests.get(analysis_url, headers=headers)
        result = a_resp.json()

        status = result.get("data", {}).get("attributes", {}).get("status")

        if status == "completed":
            return result
        
        time.sleep(3)


def verdict(result_json):
    stats = result_json["data"]["attributes"]["stats"]

    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)

    if malicious > 0 or suspicious > 0:
        return f"⚠️ PHISHING SUSPECTED!  → malicious={malicious}, suspicious={suspicious}"

    return f"✔️ Likely Clean (no major detections)"


def main():
    filename = "urls.txt"

    print(f"\n📌 Reading URLs from: {filename}")

    try:
        with open(filename, "r") as f:
            urls = [line.strip() for line in f.readlines() if line.strip()]
    except FileNotFoundError:
        print(f"[❌] {filename} not found — create it and add URLs.")
        return

    if API_KEY.startswith("PUT_") or API_KEY.strip() == "":
        print("\n⚠️ You must add your VirusTotal API key first.")
        return

    for url in urls:
        print(f"\n🔍 Scanning: {url}")
        result = scan_url(url)
        
        if result:
            print(verdict(result))


if __name__ == "__main__":
    print("\n🚀 Phishing URL Scanner Started")
    main()
    print("\n🏁 Scan Completed")
