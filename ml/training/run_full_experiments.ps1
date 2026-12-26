# Full thesis ML experiment (resumable: finished seed/model pairs are skipped).
# Phase 1: main model + baselines on 5 seeds. Phase 2: ablations on 3 seeds.
# Run from the project root:  powershell -File ml\training\run_full_experiments.ps1
$ErrorActionPreference = "Continue"
$env:PYTHONIOENCODING = "utf-8"
$py = ".\.venv\Scripts\python.exe"
& $py ml\training\experiments.py --seeds 42 43 44 45 46 --models ft_full xgb rf
& $py ml\training\experiments.py --seeds 42 43 44 --models ft_no_smote ft_no_weights
& $py ml\training\make_tables.py
"ALL DONE $(Get-Date)"
