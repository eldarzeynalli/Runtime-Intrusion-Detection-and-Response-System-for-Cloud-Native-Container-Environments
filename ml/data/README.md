# NSL-KDD Dataset

## Download Instructions

The NSL-KDD dataset is NOT included in this repository (academic license).

1. Go to: https://www.unb.ca/cic/datasets/nsl.html
2. Download: **NSL-KDD.zip**
3. Extract and place these two files here:

```
ml/data/raw/KDDTrain+.txt
ml/data/raw/KDDTest+.txt
```

## Dataset Statistics

| Split | Records | Source |
|-------|---------|--------|
| KDDTrain+ | 125,973 | Training |
| KDDTest+ | 22,544 | Test (contains novel subtypes) |

## Class Distribution (KDDTrain+)

| Class | Samples | % |
|-------|---------|---|
| normal | 67,343 | 53.46% |
| dos | 45,927 | 36.46% |
| probe | 11,656 | 9.25% |
| r2l | 995 | 0.79% |
| **u2r** | **52** | **0.04%** |

U2R is the critical rare class — only 52 samples in training.
SMOTE + class-weighted loss + threshold tuning are applied to address this.

## Reference

Tavallaee, M., Bagheri, E., Lu, W., & Ghorbani, A. A. (2009).
A detailed analysis of the KDD CUP 99 data set.
*2009 IEEE Symposium on Computational Intelligence for Security and Defense Applications.*
