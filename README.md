# 🛡️ SpoofSpot

### Unicode-Based Domain Deception Detection System

SpoofSpot is a Python-based cybersecurity application
that identifies potentially deceptive domain names
using Unicode analysis and rule-based detection.

## Features

- Unicode character analysis
- Homograph detection using a curated character map
- Mixed-script detection
- Invisible character detection
- Punycode encoding and decoding
- Rule-based risk classification
- Downloadable JSON analysis reports
- Interactive security dashboard

## Technology Stack

- Python
- Streamlit
- UnicodeData
- IDNA
- HTML and CSS

## Architecture

User Input → URL Parsing → Unicode Processing →
Detection Engine → Risk Classification → Dashboard

## Installation

Clone the repository and install dependencies.

    pip install -r requirements.txt

Run the application.

    python -m streamlit run app.py

## Limitations

- Uses a limited set of Unicode lookalikes.
- Does not perform website reputation checks.
- Does not inspect website content.
- Cannot guarantee that a domain is safe.
- Hosted analysis processes input on the Streamlit server.

## Author

Nithin G M
B.Tech Computer Science and Engineering
Puducherry Technological University