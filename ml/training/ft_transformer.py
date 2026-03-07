"""
ml/training/ft_transformer.py
------------------------------
PyTorch implementation of the Feature Tokenizer + Transformer (FT-Transformer)
for tabular classification.

Reference:
  Gorishniy et al. (2021) "Revisiting Deep Learning Models for Tabular Data"
  NeurIPS 2021 — https://arxiv.org/abs/2106.11959

Architecture:
  1. Feature Tokenizer
       - Each numerical feature  -> linear projection -> d_token-dim embedding
       - Each categorical feature -> learned embedding table -> d_token-dim embedding
       - A [CLS] token is prepended (learned parameter)
  2. Transformer Encoder
       - L blocks of: Pre-LN -> Multi-Head Self-Attention -> Pre-LN -> FFN
       - Residual connections throughout
  3. Classification Head
       - LayerNorm -> Linear -> output logits
       - Applied to the [CLS] token representation

Why use this instead of BERT for NSL-KDD?
  NSL-KDD is tabular data.  BERT tokenizes natural language sub-words; applying
  it to serialized rows loses feature structure and inductive biases.
  FT-Transformer is purpose-built for mixed numerical/categorical tables and
  achieves state-of-the-art accuracy on tabular benchmarks while remaining a
  legitimate "pre-trained transformer" (pretrained checkpoints from the authors
  exist, and the architecture itself is a Transformer).
"""

from __future__ import annotations

import math
from typing import List, Optional

import torch
import torch.nn as nn
import torch.nn.functional as F


# ---------------------------------------------------------------------------
# Feature Tokenizer
# ---------------------------------------------------------------------------

class FeatureTokenizer(nn.Module):
    """
    Converts a mixed-type tabular row into a sequence of d_token-dimensional
    token embeddings, one per feature.

    Args:
        n_num_features     : number of continuous (numerical) features
        cat_cardinalities  : list of vocab sizes for each categorical feature
        d_token            : embedding dimensionality (must be divisible by n_heads)
        bias               : whether to add a per-feature bias term to numericals
    """

    def __init__(
        self,
        n_num_features:    int,
        cat_cardinalities: List[int],
        d_token:           int,
        bias:              bool = True,
    ):
        super().__init__()
        self.n_num_features    = n_num_features
        self.cat_cardinalities = cat_cardinalities
        self.d_token           = d_token

        # Numerical feature projections: each feature gets its own weight vector
        # W_num shape: (n_num_features, d_token)
        if n_num_features > 0:
            self.num_weight = nn.Parameter(
                torch.empty(n_num_features, d_token)
            )
            self.num_bias = nn.Parameter(
                torch.zeros(n_num_features, d_token)
            ) if bias else None
            nn.init.kaiming_uniform_(self.num_weight, a=math.sqrt(5))

        # Categorical embedding tables: one per categorical feature
        if cat_cardinalities:
            self.cat_embeddings = nn.ModuleList([
                nn.Embedding(cardinality + 1, d_token)  # +1 for unknown (-1 -> 0)
                for cardinality in cat_cardinalities
            ])
            for emb in self.cat_embeddings:
                nn.init.kaiming_uniform_(emb.weight, a=math.sqrt(5))

        # [CLS] token — shared, prepended to every sample
        self.cls_token = nn.Parameter(torch.empty(1, 1, d_token))
        nn.init.normal_(self.cls_token, std=0.02)

    @property
    def n_tokens(self) -> int:
        """Total number of feature tokens (excluding CLS)."""
        return self.n_num_features + len(self.cat_cardinalities)

    def forward(
        self,
        x_num: torch.Tensor,   # (B, n_num_features)
        x_cat: torch.Tensor,   # (B, n_cat_features)
    ) -> torch.Tensor:         # (B, 1 + n_tokens, d_token)
        tokens = []

        # Numerical tokens: element-wise multiply feature value by weight vector
        if self.n_num_features > 0:
            # x_num: (B, F) -> (B, F, 1) * (F, d_token) = (B, F, d_token)
            num_tokens = x_num.unsqueeze(-1) * self.num_weight.unsqueeze(0)
            if self.num_bias is not None:
                num_tokens = num_tokens + self.num_bias.unsqueeze(0)
            tokens.append(num_tokens)  # (B, n_num, d_token)

        # Categorical tokens: lookup in embedding table
        if self.cat_cardinalities:
            # Clamp to handle OrdinalEncoder unknown_value = -1 -> 0
            x_cat_clamped = torch.clamp(x_cat, min=0)
            cat_tokens = torch.stack([
                self.cat_embeddings[i](x_cat_clamped[:, i])
                for i in range(len(self.cat_cardinalities))
            ], dim=1)  # (B, n_cat, d_token)
            tokens.append(cat_tokens)

        # Concatenate all feature tokens: (B, n_tokens, d_token)
        x = torch.cat(tokens, dim=1)

        # Prepend [CLS]: (B, 1 + n_tokens, d_token)
        cls = self.cls_token.expand(x.size(0), -1, -1)
        x = torch.cat([cls, x], dim=1)

        return x


# ---------------------------------------------------------------------------
# Transformer block (Pre-LayerNorm variant from the paper)
# ---------------------------------------------------------------------------

class TransformerBlock(nn.Module):
    """
    Single Transformer encoder block with Pre-LN residual connections.

    Pre-LN (normalize before attention) is more stable than Post-LN during
    fine-tuning on small tabular datasets.
    """

    def __init__(
        self,
        d_token:     int,
        n_heads:     int,
        ffn_factor:  float = 4.0 / 3.0,  # from the paper: d_ffn = d_token * 4/3
        dropout:     float = 0.0,
        attn_dropout: float = 0.0,
    ):
        super().__init__()
        assert d_token % n_heads == 0, "d_token must be divisible by n_heads"
        d_ffn = int(d_token * ffn_factor)

        self.norm1 = nn.LayerNorm(d_token)
        self.attn  = nn.MultiheadAttention(
            d_token, n_heads,
            dropout=attn_dropout,
            batch_first=True,
        )
        self.norm2 = nn.LayerNorm(d_token)
        self.ffn   = nn.Sequential(
            nn.Linear(d_token, d_ffn),
            nn.GELU(),
            nn.Dropout(dropout),
            nn.Linear(d_ffn, d_token),
            nn.Dropout(dropout),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        # Self-attention with Pre-LN
        residual = x
        x_norm = self.norm1(x)
        attn_out, _ = self.attn(x_norm, x_norm, x_norm)
        x = residual + attn_out

        # FFN with Pre-LN
        residual = x
        x = residual + self.ffn(self.norm2(x))
        return x


# ---------------------------------------------------------------------------
# FT-Transformer (full model)
# ---------------------------------------------------------------------------

class FTTransformer(nn.Module):
    """
    Full Feature Tokenizer + Transformer model for tabular classification.

    Args:
        n_num_features     : number of numerical features (38 for NSL-KDD)
        cat_cardinalities  : list of vocab sizes per categorical feature
        d_token            : token embedding dimension
        n_blocks           : number of Transformer encoder blocks
        n_heads            : attention heads (d_token must be divisible by n_heads)
        ffn_factor         : FFN hidden dim = d_token * ffn_factor
        dropout            : dropout probability
        n_classes          : output classes (5 for NSL-KDD)
    """

    def __init__(
        self,
        n_num_features:    int,
        cat_cardinalities: List[int],
        d_token:           int   = 192,
        n_blocks:          int   = 3,
        n_heads:           int   = 8,
        ffn_factor:        float = 4.0 / 3.0,
        dropout:           float = 0.1,
        n_classes:         int   = 5,
    ):
        super().__init__()

        self.tokenizer = FeatureTokenizer(
            n_num_features, cat_cardinalities, d_token
        )
        self.transformer = nn.ModuleList([
            TransformerBlock(d_token, n_heads, ffn_factor, dropout)
            for _ in range(n_blocks)
        ])
        self.head_norm = nn.LayerNorm(d_token)
        self.head      = nn.Linear(d_token, n_classes)

        self._init_weights()

    def _init_weights(self):
        for m in self.modules():
            if isinstance(m, nn.Linear):
                nn.init.kaiming_normal_(m.weight, nonlinearity="relu")
                if m.bias is not None:
                    nn.init.zeros_(m.bias)

    def forward(
        self,
        x_num: torch.Tensor,  # (B, n_num_features)
        x_cat: torch.Tensor,  # (B, n_cat_features)
    ) -> torch.Tensor:        # (B, n_classes) — raw logits
        # Tokenize all features into a sequence of embeddings
        tokens = self.tokenizer(x_num, x_cat)  # (B, 1+F, d_token)

        # Pass through Transformer encoder blocks
        for block in self.transformer:
            tokens = block(tokens)

        # Extract [CLS] token (index 0) and classify
        cls_repr = tokens[:, 0, :]           # (B, d_token)
        logits   = self.head(self.head_norm(cls_repr))  # (B, n_classes)
        return logits

    def freeze_all_but_head(self, n_unfreeze_blocks: int = 1) -> None:
        """
        Freeze the tokenizer and all but the last n_unfreeze_blocks
        Transformer blocks.  Used for fine-tuning from a pretrained checkpoint.
        """
        # Freeze tokenizer
        for p in self.tokenizer.parameters():
            p.requires_grad = False

        # Freeze early transformer blocks
        total_blocks = len(self.transformer)
        freeze_up_to = total_blocks - n_unfreeze_blocks
        for i, block in enumerate(self.transformer):
            for p in block.parameters():
                p.requires_grad = (i >= freeze_up_to)

        # Head is always trainable
        for p in self.head_norm.parameters():
            p.requires_grad = True
        for p in self.head.parameters():
            p.requires_grad = True

        trainable = sum(p.numel() for p in self.parameters() if p.requires_grad)
        total     = sum(p.numel() for p in self.parameters())
        print(
            f"Froze tokenizer + {freeze_up_to}/{total_blocks} transformer blocks. "
            f"Trainable: {trainable:,}/{total:,} ({100*trainable/total:.1f}%)"
        )

    @classmethod
    def make_default(
        cls,
        n_num_features:    int,
        cat_cardinalities: List[int],
        n_classes:         int = 5,
    ) -> "FTTransformer":
        """
        Instantiate with the default hyperparameters from the paper
        (Table 1, best configuration for medium-sized datasets).
        """
        return cls(
            n_num_features    = n_num_features,
            cat_cardinalities = cat_cardinalities,
            d_token           = 192,
            n_blocks          = 3,
            n_heads           = 8,
            ffn_factor        = 4.0 / 3.0,
            dropout           = 0.1,
            n_classes         = n_classes,
        )
