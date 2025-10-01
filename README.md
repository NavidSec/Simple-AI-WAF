
# Ai-WAF: Intelligent Web Application Firewall

Ai-WAF is a lightweight, intelligent Web Application Firewall (WAF) built in Python.
It uses machine learning (Multinomial Naive Bayes with TF-IDF vectorization) to detect web request attacks,
including SQL Injection (SQLi) and Cross-Site Scripting (XSS).

The system can be trained from labeled datasets, saves the trained model and vectorizer,
and runs as a local or network-facing HTTP server. Incoming requests are analyzed and,
if considered malicious, blocked. Legitimate requests are forwarded to a target server.

## Features
- Automatic training from CSV datasets
- Real-time request analysis
- SQL Injection & XSS detection
## Usage
1. Prepare labeled dataset CSV files
2. Run the training and WAF server script:
   ```bash
   sudo python3 web-sec-Ai.py
   ```
## Structure
- `web-sec-Ai.py`: main script
- `config/`: model and vectorizer storage
- `data/`: CSV dataset storage

