# 🛡️ PhishGuard AI

<p align="center">
  <strong>An interactive, privacy-conscious phishing analysis prototype for suspicious URLs, messages, and QR codes.</strong>
</p>

<p align="center">
  <img alt="Python" src="https://img.shields.io/badge/Python-3.10%2B-blue?logo=python&logoColor=white">
  <img alt="Flask" src="https://img.shields.io/badge/Backend-Flask-black?logo=flask">
  <img alt="SQLite" src="https://img.shields.io/badge/Database-SQLite-blue?logo=sqlite">
  <img alt="Status" src="https://img.shields.io/badge/Status-Prototype-orange">
  <img alt="License" src="https://img.shields.io/badge/License-Add%20License-lightgrey">
</p>

PhishGuard AI is a web-based cybersecurity awareness prototype that helps users examine suspicious messages, URLs, and QR codes. It uses heuristic checks to produce a risk score, a verdict, and explanations of the indicators detected, with recommendations to encourage safer online behavior.

> **Important:** This is a heuristic demonstration—not a trained machine-learning model or live threat-intelligence service. Scores are not calibrated probabilities and cannot guarantee that content is safe or malicious.

## ✨ Features

- **URL and message analysis:** Analyze text and URLs using heuristic checks for suspicious indicators.
- **Explainable results:** View a risk score, verdict, and detected reasons.
- **QR code scanning:** Upload a QR-code image, decode its content, and analyze the extracted text or URL.
- **Scan history:** Store previous analyses locally in SQLite, review them, or delete individual/all entries.
- **Feedback:** Submit feedback on scan results.
- **Dashboard:** View scan activity and statistics.
- **Dataset information:** Explore dataset references and illustrative synthetic sample records.
- **Evaluation learning section:** Learn about precision, recall, F1 score, and confusion matrices.
- **Privacy center:** Review privacy information and manage stored history.
- **Multilingual UI:** Interface labels are available in English, Kannada, Marathi, Urdu, Hindi, Spanish, and French.

## 🧭 System Architecture

```mermaid
flowchart TD
    A[User] --> B[PhishGuard Web UI]
    B --> C{Analysis Input}
    C --> D[Message or URL]
    C --> E[QR Image]
    D --> F[Heuristic Analysis Engine]
    E --> G[QR Decoder - OpenCV]
    G --> F
    F --> H[Risk Score and Reasons]
    H --> B
    H --> I[(Local SQLite Database)]
    I --> J[History and Dashboard Statistics]
    B --> K[Privacy Center and Feedback]
```

## 🖼️ Screenshots

Add screenshots of your running project here. For example, upload images to a repository folder named `screenshots/` and embed them:

```md
![PhishGuard Dashboard](screenshots/dashboard.png)
![Scan Results](screenshots/scan-results.png)
![QR Scanner](screenshots/qr-scanner.png)
```

## 🧰 Technology Stack

- **Frontend:** HTML, CSS, JavaScript
- **Backend:** Python, Flask
- **Storage:** SQLite
- **QR decoding:** OpenCV
- **Charts:** Chart.js (loaded through a CDN)

## ⚙️ Installation and Run

### Windows (VS Code / PowerShell)

1. Download or clone this repository and open the project folder in VS Code.
2. Open **Terminal → New Terminal**.
3. Create a virtual environment:

   ```powershell
   python -m venv .venv
   ```

4. Activate it:

   ```powershell
   .\.venv\Scripts\Activate.ps1
   ```

   If PowerShell blocks activation, run this for the current terminal session:

   ```powershell
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
   .\.venv\Scripts\Activate.ps1
   ```

5. Install dependencies:

   ```powershell
   python -m pip install -r requirements.txt
   ```

6. Start the app:

   ```powershell
   python app.py
   ```

7. Open **http://127.0.0.1:5000** in your browser.

You can also try the included Windows startup batch files, if appropriate for your environment.

## 🔐 Privacy

- Scan history is stored in a local SQLite database (`phishguard.db`) alongside the application.
- The prototype does not send scan content to a live threat-intelligence service.
- Users can clear stored scan history from the app.
- QR image processing is performed by the local application; temporary uploaded files are removed after decoding where possible.

Review the implementation and environment before deploying this application publicly.

## ⚠️ Limitations

- Analysis is heuristic-based and is not a trained or calibrated ML model.
- Risk scores are not probabilities.
- No live reputation, domain-age, certificate, redirect-chain, or blacklist checks are performed.
- Screenshot OCR analysis is not implemented in this version.
- UI translation does not mean analysis rules are translated; rules primarily recognize English indicators.
- Dataset references and synthetic examples are illustrative, not measured benchmark results.
- Dashboard charts may require internet access to load Chart.js from its CDN.

## 🎓 Project Purpose

PhishGuard AI is an academic prototype intended to demonstrate a web-based phishing-awareness workflow, explainable heuristic analysis, QR decoding, history management, and privacy-oriented design.

**Stay alert. Analyze suspicious content. Browse smarter.**
