from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path


@lru_cache(maxsize=1)
def _load_local_model(model_path: str):
    """Load a user-trained model from disk only; never downloads model files."""
    import torch
    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    path = Path(model_path).expanduser().resolve(strict=True)
    tokenizer = AutoTokenizer.from_pretrained(str(path), local_files_only=True)
    model = AutoModelForSequenceClassification.from_pretrained(
        str(path), local_files_only=True
    )
    model.eval()
    return torch, tokenizer, model


def assess_code(code: str) -> dict | None:
    """Return an optional local model assessment, or None when not configured."""
    configured = os.getenv("BUGHUNTER_ML_MODEL_PATH", "").strip()
    if not configured:
        return None
    torch, tokenizer, model = _load_local_model(configured)
    encoded = tokenizer(code, truncation=True, max_length=512, return_tensors="pt")
    with torch.inference_mode():
        logits = model(**encoded).logits
        probabilities = torch.softmax(logits, dim=-1)[0]
    if probabilities.numel() < 2:
        raise ValueError("The configured model must have two output classes.")
    vulnerable_probability = float(probabilities[1].item())
    return {
        "label": "vulnerable" if vulnerable_probability >= 0.5 else "not_vulnerable",
        "vulnerable_probability": round(vulnerable_probability, 6),
        "threshold": 0.5,
        "model_type": "local_finetuned_codebert",
        "advisory": "Experimental model signal; review deterministic findings and validate independently.",
    }
