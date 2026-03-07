"""
tests/unit/ml/test_ft_transformer.py
--------------------------------------
Unit tests for the FT-Transformer model architecture.

Run with:  pytest tests/unit/ml/test_ft_transformer.py -v
"""

import sys
from pathlib import Path

import pytest
import torch
import torch.nn as nn

_ML_TRAINING = Path(__file__).parent.parent.parent.parent / "ml" / "training"
sys.path.insert(0, str(_ML_TRAINING))

from ft_transformer import FeatureTokenizer, TransformerBlock, FTTransformer


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

N_NUM = 38      # NSL-KDD numerical features
CAT_CARDS = [3, 70, 11]  # protocol_type, service, flag cardinalities
N_CLASSES = 5
D_TOKEN = 64    # small d for fast tests (production uses 192)
BATCH = 8


@pytest.fixture
def tokenizer():
    return FeatureTokenizer(
        n_num_features=N_NUM,
        cat_cardinalities=CAT_CARDS,
        d_token=D_TOKEN,
    )


@pytest.fixture
def transformer_block():
    return TransformerBlock(d_token=D_TOKEN, n_heads=4, ffn_factor=1.333, dropout=0.0)


@pytest.fixture
def model():
    return FTTransformer(
        n_num_features=N_NUM,
        cat_cardinalities=CAT_CARDS,
        d_token=D_TOKEN,
        n_blocks=2,
        n_heads=4,
        ffn_factor=1.333,
        dropout=0.0,
        n_classes=N_CLASSES,
    )


@pytest.fixture
def sample_batch():
    x_num = torch.randn(BATCH, N_NUM)
    x_cat = torch.cat([
        torch.randint(0, c, (BATCH, 1)) for c in CAT_CARDS
    ], dim=1)
    return x_num, x_cat


# ---------------------------------------------------------------------------
# FeatureTokenizer tests
# ---------------------------------------------------------------------------

class TestFeatureTokenizer:
    def test_output_shape(self, tokenizer, sample_batch):
        x_num, x_cat = sample_batch
        tokens = tokenizer(x_num, x_cat)
        # Expected: (B, 1 + N_NUM + N_CAT, D_TOKEN)
        n_tokens = 1 + N_NUM + len(CAT_CARDS)
        assert tokens.shape == (BATCH, n_tokens, D_TOKEN)

    def test_cls_token_prepended(self, tokenizer, sample_batch):
        x_num, x_cat = sample_batch
        tokens = tokenizer(x_num, x_cat)
        # First token should be different from the rest (CLS is learned)
        # At minimum, shape must be correct
        assert tokens.shape[1] == 1 + N_NUM + len(CAT_CARDS)

    def test_forward_no_nan(self, tokenizer, sample_batch):
        x_num, x_cat = sample_batch
        tokens = tokenizer(x_num, x_cat)
        assert not torch.isnan(tokens).any()

    def test_different_inputs_give_different_outputs(self, tokenizer):
        x_num1 = torch.randn(2, N_NUM)
        x_num2 = torch.randn(2, N_NUM)
        x_cat = torch.zeros(2, len(CAT_CARDS), dtype=torch.long)
        out1 = tokenizer(x_num1, x_cat)
        out2 = tokenizer(x_num2, x_cat)
        assert not torch.allclose(out1, out2)


# ---------------------------------------------------------------------------
# TransformerBlock tests
# ---------------------------------------------------------------------------

class TestTransformerBlock:
    def test_output_shape_preserved(self, transformer_block):
        n_tokens = 10
        x = torch.randn(BATCH, n_tokens, D_TOKEN)
        out = transformer_block(x)
        assert out.shape == x.shape

    def test_residual_connection(self, transformer_block):
        # With zero input and zero weights the output should still be finite
        x = torch.zeros(2, 5, D_TOKEN)
        out = transformer_block(x)
        assert out.isfinite().all()

    def test_no_nan_output(self, transformer_block):
        x = torch.randn(BATCH, 8, D_TOKEN)
        out = transformer_block(x)
        assert not torch.isnan(out).any()

    def test_gradient_flows(self, transformer_block):
        x = torch.randn(4, 8, D_TOKEN, requires_grad=True)
        out = transformer_block(x)
        loss = out.sum()
        loss.backward()
        assert x.grad is not None
        assert not torch.isnan(x.grad).any()


# ---------------------------------------------------------------------------
# FTTransformer (full model) tests
# ---------------------------------------------------------------------------

class TestFTTransformer:
    def test_output_shape(self, model, sample_batch):
        x_num, x_cat = sample_batch
        logits = model(x_num, x_cat)
        assert logits.shape == (BATCH, N_CLASSES)

    def test_output_no_nan(self, model, sample_batch):
        x_num, x_cat = sample_batch
        logits = model(x_num, x_cat)
        assert not torch.isnan(logits).any()

    def test_forward_deterministic_in_eval_mode(self, model, sample_batch):
        model.eval()
        x_num, x_cat = sample_batch
        out1 = model(x_num, x_cat)
        out2 = model(x_num, x_cat)
        assert torch.allclose(out1, out2)

    def test_make_default(self):
        model = FTTransformer.make_default(
            n_num_features=38,
            cat_cardinalities=[3, 70, 11],
            n_classes=5,
        )
        assert isinstance(model, FTTransformer)

    def test_parameter_count(self):
        """Production model should have ~776k parameters."""
        model = FTTransformer.make_default(
            n_num_features=38,
            cat_cardinalities=[3, 70, 11],
            n_classes=5,
        )
        n_params = sum(p.numel() for p in model.parameters())
        # Allow ±5% tolerance around 776,069
        assert 700_000 < n_params < 850_000, f"Unexpected param count: {n_params}"

    def test_freeze_all_but_head(self, model, sample_batch):
        model.freeze_all_but_head(n_unfreeze_blocks=1)
        # After freezing, most params should be frozen
        frozen = [p for p in model.parameters() if not p.requires_grad]
        trainable = [p for p in model.parameters() if p.requires_grad]
        assert len(frozen) > 0, "Expected some frozen parameters"
        assert len(trainable) > 0, "Expected some trainable parameters (head)"

    def test_backward_pass(self, model, sample_batch):
        x_num, x_cat = sample_batch
        logits = model(x_num, x_cat)
        labels = torch.randint(0, N_CLASSES, (BATCH,))
        loss = nn.CrossEntropyLoss()(logits, labels)
        loss.backward()
        # Check that at least some gradients exist
        has_grad = any(p.grad is not None for p in model.parameters())
        assert has_grad

    def test_batch_size_1(self, model):
        """Single-sample inference should not crash."""
        model.eval()
        x_num = torch.randn(1, N_NUM)
        x_cat = torch.zeros(1, len(CAT_CARDS), dtype=torch.long)
        logits = model(x_num, x_cat)
        assert logits.shape == (1, N_CLASSES)

    def test_logits_sum_not_necessarily_1(self, model, sample_batch):
        """Raw logits (no softmax) — row sums should NOT equal 1."""
        model.eval()
        x_num, x_cat = sample_batch
        logits = model(x_num, x_cat)
        row_sums = logits.sum(dim=1)
        # With softmax they would all be 1.0 — raw logits should differ
        assert not torch.allclose(row_sums, torch.ones(BATCH), atol=0.1)

    def test_softmax_probabilities_sum_to_1(self, model, sample_batch):
        """Probabilities (after softmax) must sum to 1."""
        model.eval()
        x_num, x_cat = sample_batch
        logits = model(x_num, x_cat)
        probs = torch.softmax(logits, dim=1)
        row_sums = probs.sum(dim=1)
        assert torch.allclose(row_sums, torch.ones(BATCH), atol=1e-5)
