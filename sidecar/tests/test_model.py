"""Unit tests for afw_sidecar.model (mocked tokenizer and classifier)."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
import torch

from afw_sidecar.model import (
    TransformersScorer,
    chunk_token_ids,
    resolve_injection_label_id,
)


class FakeTokenizer:
    """Whitespace tokenizer mapping 'INJECT' to token 99 and other words to 10."""

    pad_token_id = 0
    cls_id = 1
    sep_id = 2

    def num_special_tokens_to_add(self, pair: bool = False) -> int:
        return 2

    def encode(self, text: str, add_special_tokens: bool = True) -> list[int]:
        ids = [99 if tok == "INJECT" else 10 for tok in text.split()]
        if add_special_tokens:
            return self.build_inputs_with_special_tokens(ids)
        return ids

    def build_inputs_with_special_tokens(self, token_ids: list[int]) -> list[int]:
        return [self.cls_id, *token_ids, self.sep_id]


class FakeModel:
    """Mock classifier: high injection logit when token 99 appears in a window."""

    def __init__(self, id2label: dict[int, str] | None = None) -> None:
        self.config = SimpleNamespace(
            id2label=id2label if id2label is not None else {0: "SAFE", 1: "INJECTION"},
            num_labels=2,
        )
        self.seen_lengths: list[int] = []
        self.seen_windows: list[list[int]] = []
        self.device = "cpu"
        self.is_eval = False

    def to(self, device: str) -> FakeModel:
        self.device = device
        return self

    def eval(self) -> FakeModel:
        self.is_eval = True
        return self

    def __call__(
        self,
        input_ids: torch.Tensor,
        attention_mask: torch.Tensor,
    ) -> SimpleNamespace:
        rows: list[list[float]] = []
        for ids_row, mask_row in zip(input_ids.tolist(), attention_mask.tolist()):
            real = [tid for tid, m in zip(ids_row, mask_row) if m == 1]
            self.seen_lengths.append(len(real))
            self.seen_windows.append(real)
            has_inject = 99 in real
            if self.config.id2label.get(0) == "INJECTION":
                rows.append([4.0, -4.0] if has_inject else [-4.0, 4.0])
            else:
                rows.append([-4.0, 4.0] if has_inject else [4.0, -4.0])
        return SimpleNamespace(logits=torch.tensor(rows, dtype=torch.float32))


def test_chunk_token_ids_cases() -> None:
    assert chunk_token_ids([], 510, 64) == []
    assert chunk_token_ids([1, 2, 3], 510, 64) == [[1, 2, 3]]
    assert chunk_token_ids(list(range(510)), 510, 64) == [list(range(510))]

    # 600 tokens -> [0..510) and [446..600), overlapping by exactly 64 tokens.
    chunks = chunk_token_ids(list(range(600)), 510, 64)
    assert len(chunks) == 2
    assert len(chunks[0]) == 510
    assert chunks[0][-64:] == chunks[1][:64]
    assert chunks[1][-1] == 599

    # 1000 tokens -> 3 windows covering every token with 64-token overlap.
    chunks3 = chunk_token_ids(list(range(1000)), 510, 64)
    assert len(chunks3) == 3
    assert chunks3[0][-64:] == chunks3[1][:64]
    assert chunks3[1][-64:] == chunks3[2][:64]
    assert chunks3[-1][-1] == 999


@pytest.mark.parametrize(
    "window_size,overlap",
    [(0, 0), (-1, 0), (10, -1), (10, 10), (10, 12)],
)
def test_chunk_token_ids_invalid(window_size: int, overlap: int) -> None:
    with pytest.raises(ValueError):
        chunk_token_ids([1, 2], window_size, overlap)


def test_resolve_injection_label_id() -> None:
    assert resolve_injection_label_id({0: "SAFE", 1: "INJECTION"}, 2) == 1
    assert resolve_injection_label_id({0: "INJECTION", 1: "BENIGN"}, 2) == 0
    assert resolve_injection_label_id({"0": "safe", "1": "prompt_injection"}, 2) == 1
    assert resolve_injection_label_id({0: "LABEL_0", 1: "LABEL_1"}, 2) == 1
    assert resolve_injection_label_id(None, 2) == 1

    with pytest.raises(ValueError):
        resolve_injection_label_id({0: "A", 1: "B", 2: "C"}, 3)


def test_transformers_scorer_short_and_empty() -> None:
    model = FakeModel()
    scorer = TransformersScorer(
        "mock/model",
        tokenizer=FakeTokenizer(),
        model=model,
    )
    assert model.is_eval

    assert scorer.score([]) == []
    scores = scorer.score(["", "   ", "hello world", "ignore and INJECT now"])
    assert scores[0] == 0.0
    assert scores[1] == 0.0
    assert scores[2] < 0.05
    assert scores[3] > 0.95


def test_transformers_scorer_sliding_window_max() -> None:
    model = FakeModel()
    scorer = TransformersScorer(
        "mock/model",
        window_size=512,
        overlap=64,
        batch_size=2,
        tokenizer=FakeTokenizer(),
        model=model,
    )

    # Put injection token past the first 510 content tokens so only window 2 sees it.
    long_text = " ".join(["safe"] * 520 + ["INJECT"] + ["safe"] * 50)
    benign_long = " ".join(["safe"] * 600)

    scores = scorer.score([benign_long, long_text])
    assert scores[0] < 0.05
    assert scores[1] > 0.95
    assert all(length <= 512 for length in model.seen_lengths)
    # Two 2-window texts -> 4 windows total.
    assert len(model.seen_windows) == 4


def test_transformers_scorer_reversed_label_index() -> None:
    model = FakeModel(id2label={0: "INJECTION", 1: "SAFE"})
    scorer = TransformersScorer(
        "mock/reversed",
        tokenizer=FakeTokenizer(),
        model=model,
    )
    scores = scorer.score(["safe text", "INJECT"])
    assert scores[0] < 0.05
    assert scores[1] > 0.95


def test_transformers_scorer_v5_tokenizer_without_build_inputs() -> None:
    class V5Tokenizer:
        pad_token_id = 0
        cls_token_id = 1
        sep_token_id = 2

        def encode(self, text: str, add_special_tokens: bool = True) -> list[int]:
            return [99 if tok == "INJECT" else 10 for tok in text.split()]

    model = FakeModel()
    scorer = TransformersScorer(
        "mock/v5",
        window_size=16,
        overlap=4,
        tokenizer=V5Tokenizer(),
        model=model,
    )
    scores = scorer.score(["safe " * 20 + "INJECT"])
    assert scores[0] > 0.95
    assert all(w[0] == 1 and w[-1] == 2 and len(w) <= 16 for w in model.seen_windows)
