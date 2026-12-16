"""Prompt-injection classification model with sliding-window scoring."""

from __future__ import annotations

import os
import threading
from collections.abc import Mapping, Sequence
from typing import Any, Protocol

DEFAULT_MODEL_ID = "protectai/deberta-v3-base-prompt-injection-v2"
DEFAULT_WINDOW_SIZE = 512
DEFAULT_WINDOW_OVERLAP = 64
DEFAULT_BATCH_SIZE = 16


class Scorer(Protocol):
    """Interface implemented by scoring backends and test doubles."""

    model_id: str

    def score(self, texts: Sequence[str]) -> list[float]:
        """Return one prompt-injection probability in [0.0, 1.0] per text."""
        ...


def chunk_token_ids(
    token_ids: Sequence[int],
    window_size: int,
    overlap: int,
) -> list[list[int]]:
    """Split token_ids into overlapping windows of at most window_size tokens."""
    if window_size < 1:
        raise ValueError(f"window_size must be >= 1, got {window_size}")
    if overlap < 0 or overlap >= window_size:
        raise ValueError(
            f"overlap must satisfy 0 <= overlap < window_size ({window_size}), got {overlap}"
        )
    n = len(token_ids)
    if n == 0:
        return []
    if n <= window_size:
        return [list(token_ids)]

    step = window_size - overlap
    windows: list[list[int]] = []
    start = 0
    while start < n:
        end = min(start + window_size, n)
        windows.append(list(token_ids[start:end]))
        if end >= n:
            break
        start += step
    return windows


def resolve_injection_label_id(
    id2label: Mapping[int | str, str] | None,
    num_labels: int,
) -> int:
    """Find the class index for prompt injection from a model's id2label map."""
    if num_labels < 2:
        raise ValueError(f"classification model must have >= 2 labels, got {num_labels}")

    normalized: dict[int, str] = {}
    if id2label:
        for raw_idx, name in id2label.items():
            try:
                idx = int(raw_idx)
            except (TypeError, ValueError):
                continue
            if 0 <= idx < num_labels:
                normalized[idx] = str(name).strip().upper()

    # Exact match first, then common positive-class label names in priority order.
    for idx, name in normalized.items():
        if name == "INJECTION":
            return idx
    for token in ("INJECT", "MALICIOUS", "UNSAFE", "JAILBREAK", "POSITIVE", "LABEL_1"):
        for idx, name in normalized.items():
            if token in name:
                return idx

    if num_labels == 2:
        return 1
    raise ValueError(
        f"cannot identify injection label from id2label={dict(normalized)}"
    )


def _env_offline() -> bool:
    return os.environ.get("HF_HUB_OFFLINE", "").strip().lower() in ("1", "true", "yes")


def _resolve_special_token_ids(tokenizer: Any) -> tuple[list[int], list[int]]:
    """Return (prefix_ids, suffix_ids) for wrapping content token windows."""
    prefix: list[int] = []
    suffix: list[int] = []
    start_id = getattr(tokenizer, "cls_token_id", None)
    if start_id is None:
        start_id = getattr(tokenizer, "bos_token_id", None)
    if start_id is not None:
        prefix.append(int(start_id))

    end_id = getattr(tokenizer, "sep_token_id", None)
    if end_id is None:
        end_id = getattr(tokenizer, "eos_token_id", None)
    if end_id is not None:
        suffix.append(int(end_id))
    return prefix, suffix


class TransformersScorer:
    """Scores texts with a Hugging Face sequence classifier using 512-token windows."""

    def __init__(
        self,
        model_id: str = DEFAULT_MODEL_ID,
        *,
        device: str = "cpu",
        window_size: int = DEFAULT_WINDOW_SIZE,
        overlap: int = DEFAULT_WINDOW_OVERLAP,
        batch_size: int = DEFAULT_BATCH_SIZE,
        local_files_only: bool | None = None,
        tokenizer: Any = None,
        model: Any = None,
    ) -> None:
        if batch_size < 1:
            raise ValueError(f"batch_size must be >= 1, got {batch_size}")
        if window_size < 1:
            raise ValueError(f"window_size must be >= 1, got {window_size}")
        if overlap < 0 or overlap >= window_size:
            raise ValueError(
                f"overlap must satisfy 0 <= overlap < window_size ({window_size}), got {overlap}"
            )

        self.model_id = model_id
        self.device = device
        self.window_size = window_size
        self.overlap = overlap
        self.batch_size = batch_size
        self._lock = threading.Lock()

        offline = _env_offline() if local_files_only is None else local_files_only
        if tokenizer is None or model is None:
            from transformers import AutoModelForSequenceClassification, AutoTokenizer

            if tokenizer is None:
                tokenizer = AutoTokenizer.from_pretrained(
                    model_id,
                    local_files_only=offline,
                )
            if model is None:
                model = AutoModelForSequenceClassification.from_pretrained(
                    model_id,
                    local_files_only=offline,
                )

        self._tokenizer = tokenizer
        self._model = model
        if hasattr(self._model, "to"):
            self._model.to(self.device)
        if hasattr(self._model, "eval"):
            self._model.eval()

        self._prefix_ids, self._suffix_ids = _resolve_special_token_ids(self._tokenizer)
        num_special = len(self._prefix_ids) + len(self._suffix_ids)
        if hasattr(self._tokenizer, "build_inputs_with_special_tokens") and hasattr(
            self._tokenizer, "num_special_tokens_to_add"
        ):
            num_special = max(0, int(self._tokenizer.num_special_tokens_to_add(pair=False)))
        self._content_window = window_size - num_special
        if self._content_window <= overlap:
            raise ValueError(
                f"window_size ({window_size}) minus special tokens ({num_special}) "
                f"must exceed overlap ({overlap})"
            )

        pad_id = getattr(self._tokenizer, "pad_token_id", None)
        self._pad_token_id = 0 if pad_id is None else int(pad_id)

        cfg = getattr(self._model, "config", None)
        id2label = getattr(cfg, "id2label", None) if cfg is not None else None
        num_labels = getattr(cfg, "num_labels", 2) if cfg is not None else 2
        self._injection_idx = resolve_injection_label_id(id2label, int(num_labels))

    def score(self, texts: Sequence[str]) -> list[float]:
        """Score each text; long texts take the highest score across windows."""
        if not texts:
            return []

        import torch

        scores = [0.0] * len(texts)
        windows: list[tuple[int, list[int]]] = []

        with self._lock:
            for idx, text in enumerate(texts):
                if not text or not text.strip():
                    continue
                token_ids = self._tokenizer.encode(text, add_special_tokens=False)
                for chunk in chunk_token_ids(token_ids, self._content_window, self.overlap):
                    if hasattr(self._tokenizer, "build_inputs_with_special_tokens"):
                        wrapped = list(self._tokenizer.build_inputs_with_special_tokens(chunk))
                    else:
                        wrapped = [*self._prefix_ids, *chunk, *self._suffix_ids]
                    windows.append((idx, wrapped))

            if not windows:
                return scores

            with torch.no_grad():
                for start in range(0, len(windows), self.batch_size):
                    batch = windows[start : start + self.batch_size]
                    max_len = max(len(ids) for _, ids in batch)
                    padded_ids: list[list[int]] = []
                    masks: list[list[int]] = []
                    for _, ids in batch:
                        pad_len = max_len - len(ids)
                        padded_ids.append(ids + [self._pad_token_id] * pad_len)
                        masks.append([1] * len(ids) + [0] * pad_len)

                    input_tensor = torch.tensor(
                        padded_ids, dtype=torch.long, device=self.device
                    )
                    mask_tensor = torch.tensor(
                        masks, dtype=torch.long, device=self.device
                    )
                    outputs = self._model(
                        input_ids=input_tensor,
                        attention_mask=mask_tensor,
                    )
                    probs = torch.softmax(outputs.logits, dim=-1)[:, self._injection_idx]
                    for (text_idx, _), prob in zip(batch, probs.tolist()):
                        val = max(0.0, min(1.0, float(prob)))
                        if val > scores[text_idx]:
                            scores[text_idx] = val

        return scores
