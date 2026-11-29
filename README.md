# PhishGuard AI - AI-Powered Scam, Phishing & Digital Fraud Detection System
**Team Integrity | Challenge AI-PS01**

A complete working full-stack prototype: Flask (Python) backend + responsive HTML/CSS/JS frontend.

## Features
- Analyze **messages (SMS/email)**, **URLs** and **QR codes** with a 0-100 explainable risk score
- Three-way classification: Safe / Suspicious / Potentially Fraudulent
- Suspicious phrase detection, URL shortener/TLD/homoglyph/brand-impersonation checks
- QR code upload -> decoded locally -> link inside analyzed (never opened)
- **Statistics dashboard** (totals, verdict breakdown, input-type breakdown, model metrics)
- **Datasets page** listing public datasets (PhishTank, OpenPhish, UCI SMS Spam, etc.)
- **Persistent scan history** with delete + CSV export
- **Privacy policy** covering URL, message and QR checking history
- **Admin feedback loop** (mark results correct/incorrect)
- **Multilingual UI**: English, Marathi, Kannada, Urdu (RTL), Hindi, Tamil, Telugu, Bengali

## Run it
```bash
pip install -r requirements.txt
python app.py
```
Open http://localhost:5000

> QR scanning needs `pyzbar` (which uses the ZBar shared library).
> - Ubuntu/Debian: `sudo apt install libzbar0`
> - macOS: `brew install zbar`
> - Windows: pip wheels usually bundle it. Without it, all other features still work.

## Tech stack
Frontend: HTML5, CSS3, vanilla JS (i18n via JSON dictionaries)
Backend: Python Flask, SQLite (history + feedback), deterministic rule engine
Datasets: public phishing URL & SMS spam corpora (see Datasets page)

## Project structure
```
phishguard_ai/
├── app.py               # Flask backend (API + pages)
├── requirements.txt
├── data/datasets.json   # dataset metadata
├── static/css/style.css
├── static/js/app.js     # frontend logic + i18n loader
├── static/i18n/*.json   # 8 language dictionaries
└── templates/           # index, dashboard, datasets, history, privacy
```
