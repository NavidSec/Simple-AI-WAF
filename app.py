#!/usr/bin/env python3
import os
from pathlib import Path
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import MultinomialNB
from sklearn.metrics import classification_report, accuracy_score
import joblib
from http.server import BaseHTTPRequestHandler, HTTPServer
import logging
import requests

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
CONFIG_DIR = BASE_DIR / "config"
CSV1 = DATA_DIR / "xss-sqli.csv"
CSV2 = DATA_DIR / "xss-sqli-s.csv"
MODEL_P = CONFIG_DIR / "model.pkl"
VECT_P = CONFIG_DIR / "vectorizer.pkl"
GLOBAL_MODEL = None
GLOBAL_VECT = None

def load_data(file1, file2):
    f1 = Path(os.path.expanduser(str(file1))).resolve()
    f2 = Path(os.path.expanduser(str(file2))).resolve()
    if not f1.is_file() or not f2.is_file():
        raise FileNotFoundError(f"Data files not found: {f1}, {f2}")
    df1 = pd.read_csv(f1, on_bad_lines="skip")
    df2 = pd.read_csv(f2, on_bad_lines="skip")
    return pd.concat([df1, df2], ignore_index=True)

def preprocess_data(data):
    vectorizer = TfidfVectorizer()
    X = vectorizer.fit_transform(data["request"])
    y = data["label"]
    return X, y, vectorizer

def split_data(X, y):
    return train_test_split(X, y, test_size=0.2, random_state=42)

def train_model(X_train, y_train):
    model = MultinomialNB()
    model.fit(X_train, y_train)
    return model

def evaluate_model(model, X_test, y_test):
    y_pred = model.predict(X_test)
    print("Model Performance Report:")
    print(classification_report(y_test, y_pred))
    print(f"Model Accuracy: {accuracy_score(y_test, y_pred) * 100:.2f}%")

def detect_attack(request_text, model, vectorizer):
    try:
        rv = vectorizer.transform([request_text])
        pred = model.predict(rv)[0]
    except Exception as e:
        return f"ERROR_PREDICT:{e}"
    label_map = {0: "NORMAL", 1: "SQLI", 2: "XSS"}
    return label_map.get(pred, "UNKNOWN")

def save_model(model, vectorizer, model_path=MODEL_P, vectorizer_path=VECT_P):
    joblib.dump(model, model_path)
    joblib.dump(vectorizer, vectorizer_path)
    print("Model and vectorizer saved")

def load_model(model_path=MODEL_P, vectorizer_path=VECT_P):
    model = joblib.load(model_path)
    vectorizer = joblib.load(vectorizer_path)
    return model, vectorizer

def mask_sensitive(s, keep=200):
    if not isinstance(s, str):
        return str(s)
    return s if len(s) <= keep else s[:keep] + "...[truncated]"

class WAFRequestHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.process_request()

    def do_POST(self):
        self.process_request()

    def process_request(self):
        global GLOBAL_MODEL, GLOBAL_VECT
        request_line = self.requestline
        client_ip = self.client_address[0]
        headers = dict(self.headers)
        content_length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_length).decode("utf-8", errors="ignore") if content_length else ""
        full_request = f"{request_line}\nHeaders:{mask_sensitive(headers)}\nBody:{mask_sensitive(body)}"
        result = detect_attack(full_request, GLOBAL_MODEL, GLOBAL_VECT)
        with open(BASE_DIR / "log.txt", "a", encoding="utf-8") as lf:
            lf.write(f"IP:{client_ip}\nRequest:{full_request}\nResult:{result}\n{'-'*50}\n")
        if result == "NORMAL":
            forward_url = "https://192.168.8.201/"
            try:
                method = self.command.upper()
                timeout = 5
                if method == "GET":
                    resp = requests.get(forward_url, params=body if body else None, timeout=timeout, verify=False)
                else:
                    resp = requests.request(method, forward_url, data=body.encode("utf-8"), timeout=timeout, verify=False)
                self.send_response(resp.status_code)
                ct = resp.headers.get("Content-Type", "text/html")
                self.send_header("Content-type", ct)
                self.end_headers()
                self.wfile.write(resp.content)
            except Exception as e:
                self.send_response(502)
                self.end_headers()
                self.wfile.write(f"Error forwarding: {e}".encode("utf-8"))
        else:
            self.send_response(403)
            self.send_header("Content-type", "text/plain")
            self.end_headers()
            self.wfile.write(f"Blocked:{result}".encode("utf-8"))

def run_waf_server(port=8081):
    logging.basicConfig(level=logging.INFO)
    server_address = ("", port)
    httpd = HTTPServer(server_address, WAFRequestHandler)
    logging.info(f"WAF server running on port {port}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    httpd.server_close()
    logging.info("Stopping WAF server")

if __name__ == "__main__":
    if CSV1.exists() and CSV2.exists():
        print("Loading data from CSVs")
        data = load_data(CSV1, CSV2)
        print(f"Total samples: {len(data)}")
        X, y, vectorizer = preprocess_data(data)
        X_train, X_test, y_train, y_test = split_data(X, y)
        model = train_model(X_train, y_train)
        evaluate_model(model, X_test, y_test)
        save_model(model, vectorizer)
        GLOBAL_MODEL, GLOBAL_VECT = model, vectorizer
        run_waf_server(port=8081)
    else:
        if MODEL_P.exists() and VECT_P.exists():
            print("Loading saved model")
            GLOBAL_MODEL, GLOBAL_VECT = load_model()
            run_waf_server(port=8081)
        else:
            raise SystemExit("CSV files not found and saved model not available")
