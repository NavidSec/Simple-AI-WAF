# Simple-AI-WAF

A small experiment: can a basic ML classifier tell malicious requests from normal ones? The model is Multinomial Naive Bayes over TF-IDF features, trained on labeled request data, with a focus on SQL injection and XSS payloads.

It runs as a local HTTP server. Incoming requests get classified; ones that look malicious are blocked, the rest are forwarded to a target server. It is a learning project, not something I would put in front of a production site.

## Setup

```bash
git clone https://github.com/NavidSec/Simple-AI-WAF.git
cd Simple-AI-WAF
pip install -r requirements.txt
```

## Usage

Training data goes in `data/` as CSV files with `request` and `label` columns (`xss-sqli.csv` and `xss-sqli-s.csv` by default). The trained model and vectorizer are saved under `config/`.

```bash
python3 app.py
```

`test-app.py` is a small companion script for trying requests against it.

## Layout

- `app.py` — training and the WAF server
- `data/` — labeled CSV datasets
- `config/` — saved model and vectorizer

## License

MIT. See [LICENSE](LICENSE).
