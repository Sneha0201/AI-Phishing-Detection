import os
import time
import requests
from dotenv import load_dotenv

load_dotenv()

API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
BASE_URL = "https://www.virustotal.com/api/v3"

def scan_url_with_virustotal(url):

    if not API_KEY:
        return {
            "success": False,
            "message": "VirusTotal API key is missing."
        }

    headers = {
        "x-apikey": API_KEY,
        "accept": "application/json"
    }

    try:
        response = requests.post(
            f"{BASE_URL}/urls",
            headers=headers,
            data={"url": url},
            timeout=20
        )

        if response.status_code == 200:
            data = response.json()

            return {
                "success": True,
                "message": "URL submitted successfully.",
                "analysis_id": data["data"]["id"]
            }

        if response.status_code == 401:
            message = "Invalid VirusTotal API key."
        elif response.status_code == 429:
            message = "VirusTotal API rate limit reached."
        else:
            message = f"VirusTotal error: {response.status_code}"

        return {"success": False, "message": message}

    except requests.exceptions.RequestException:
        return {
            "success": False,
            "message": "Unable to connect to VirusTotal."
        }

def get_virustotal_report(analysis_id):

    if not API_KEY:
        return {
            "success": False,
            "message": "VirusTotal API key is missing."
        }

    headers = {
        "x-apikey": API_KEY,
        "accept": "application/json"
    }

    for attempt in range(4):

        try:
            response = requests.get(
                f"{BASE_URL}/analyses/{analysis_id}",
                headers=headers,
                timeout=20
            )

            if response.status_code == 200:

                data = response.json()
                attributes = data["data"]["attributes"]

                if attributes.get("status") == "completed":

                    stats = attributes.get("stats", {})

                    return {
                        "success": True,
                        "status": "Completed",
                        "malicious": stats.get("malicious", 0),
                        "suspicious": stats.get("suspicious", 0),
                        "harmless": stats.get("harmless", 0),
                        "undetected": stats.get("undetected", 0),
                        "message": "VirusTotal analysis completed."
                    }

                if attempt < 3:
                    time.sleep(3)

            elif response.status_code == 401:
                return {
                    "success": False,
                    "message": "Invalid VirusTotal API key."
                }

            elif response.status_code == 429:
                return {
                    "success": False,
                    "message": "VirusTotal API rate limit reached."
                }

            else:
                return {
                    "success": False,
                    "message": f"VirusTotal error: {response.status_code}"
                }

        except requests.exceptions.RequestException:
            return {
                "success": False,
                "message": "Unable to retrieve VirusTotal report."
            }

    return {
        "success": True,
        "status": "Pending",
        "message": "Analysis is still processing. Please try again later."
    }