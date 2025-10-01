#!/usr/bin/env python3
from joblib import load
from pathlib import Path
import os
import pandas as pd
import matplotlib.pyplot as plt
import numpy as np

model_path = "~/projects/Ai-WAF/config/model.pkl"
vectorizer_path = "~/projects/Ai-WAF/config/vectorizer.pkl"

def resolve_path(p):
    return Path(os.path.expanduser(str(p))).resolve()

def load_model_and_vectorizer(model_path, vectorizer_path):
    mp = resolve_path(model_path)
    vp = resolve_path(vectorizer_path)
    if not mp.is_file() or not vp.is_file():
        raise FileNotFoundError(f"Model or vectorizer not found: {mp}, {vp}")
    model = load(mp)
    vectorizer = load(vp)
    print(f"Model loaded successfully: {type(model)}")
    print(f"Vectorizer loaded successfully: {type(vectorizer)}")
    return model, vectorizer

def show_vectorizer_details(vectorizer):
    if hasattr(vectorizer, "get_feature_names_out"):
        features = vectorizer.get_feature_names_out()
        print(f"\nNumber of features: {len(features)}")
        print("Sample features:", list(features[:10]))

def visualize_top_features(model, vectorizer, top_n=10, class_index=None):
    features = vectorizer.get_feature_names_out()
    if hasattr(model, "coef_"):
        coef = np.asarray(model.coef_)
        if coef.ndim == 1:
            series = pd.Series(coef, index=features)
        else:
            idx = 0 if class_index is None else class_index
            series = pd.Series(coef[idx], index=features)
        top = series.sort_values(ascending=False)[:top_n]
    elif hasattr(model, "feature_log_prob_"):
        flp = np.asarray(model.feature_log_prob_)
        idx = 0 if class_index is None else class_index
        series = pd.Series(flp[idx], index=features)
        top = series.sort_values(ascending=False)[:top_n]
    else:
        print("Model has no coef_ or feature_log_prob_. Cannot visualize features.")
        return
    plt.figure(figsize=(10, 6))
    top.sort_values().plot(kind="barh")
    plt.title(f"Top {top_n} features for class {index if (locals().get('index',None) is not None) else (class_index if class_index is not None else 0)}")
    plt.xlabel("Weight / log-prob")
    plt.tight_layout()
    plt.show()

def predict_request(model, vectorizer, request_sample):
    rv = vectorizer.transform([request_sample])
    try:
        prediction = model.predict(rv)[0]
    except Exception as e:
        return f"ErrorPredict:{e}"
    label_map = {0: "Normal", 1: "SQL Injection", 2: "XSS"}
    return label_map.get(int(prediction), "Unknown")

def interactive_detection(model, vectorizer):
    print("Enter web requests to detect potential attacks (type 'exit' to quit):")
    while True:
        try:
            user_input = input("Request: ")
        except (EOFError, KeyboardInterrupt):
            print("\nExiting detection system.")
            break
        if user_input.strip().lower() == "exit":
            print("Exiting detection system.")
            break
        result = predict_request(model, vectorizer, user_input)
        print(f"Prediction result: {result}\n")

if __name__ == "__main__":
    model, vectorizer = load_model_and_vectorizer(model_path, vectorizer_path)
    show_vectorizer_details(vectorizer)
    visualize_top_features(model, vectorizer, top_n=10, class_index=2)
    interactive_detection(model, vectorizer)
