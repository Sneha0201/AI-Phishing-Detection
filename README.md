# AI Phishing Detection Platform

An AI-assisted cybersecurity web application that detects potentially malicious URLs and phishing emails using rule-based analysis and VirusTotal API integration.

## Features

- **URL Detection:** Analyzes URLs and assigns a risk score.
- **Email Detection:** Identifies suspicious phrases, urgency, and sensitive information requests.
- **VirusTotal Integration:** Checks URL reputation using VirusTotal.
- **User Authentication:** Secure registration and login with password hashing.
- **Scan History:** Stores previous URL and email scans.
- **Security Dashboard:** Displays scan statistics and risk categories.

## Technologies Used

- Python
- Flask
- SQLite
- HTML, CSS, Bootstrap
- JavaScript
- VirusTotal API
- Flask-Login

## Project Structure

```text
AI-Phishing-Detection/
│
├── app.py
├── url_detector.py
├── email_detector.py
├── database.py
├── virustotal.py
├── requirements.txt
├── .gitignore
├── templates/
├── static/
└── README.md
```

## Installation and Setup

1. Clone the repository:

```bash
git clone https://github.com/Sneha0201/AI-Phishing-Detection.git
```

2. Open the project directory:

```bash
cd AI-Phishing-Detection
```

3. Create and activate a virtual environment:

```bash
python -m venv venv
venv\Scripts\activate
```

4. Install dependencies:

```bash
pip install -r requirements.txt
```

5. Create a `.env` file in the project root:

```env
SECRET_KEY=your_secret_key
VIRUSTOTAL_API_KEY=your_virustotal_api_key
```

Replace the placeholder values with your own secrets. Never upload the `.env` file.

6. Run the application:

```bash
python app.py
```

7. Open the application:

```text
http://127.0.0.1:5000/
```

## Security Note

The application is intended for educational and demonstration purposes. Detection scores are heuristic indicators and should not be treated as definitive proof that a URL or email is safe or malicious. VirusTotal results may be unavailable or delayed.

## Author

Sneha Chaurasia

**Project:** AI Phishing Detection Platform