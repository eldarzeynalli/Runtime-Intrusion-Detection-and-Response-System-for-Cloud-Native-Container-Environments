# Completes the 2x2 ablation (SMOTE x class weights) on seeds 42-46. Resumable.
# Shorter runs first. Run from the project root.
$ErrorActionPreference = "Continue"
$env:PYTHONIOENCODING = "utf-8"
$py = ".\.venv\Scripts\python.exe"
& $py ml\training\experiments.py --seeds 42 43 44 45 46 --models ft_neither
& $py ml\training\experiments.py --seeds 45 46 --models ft_no_smote
& $py ml\training\experiments.py --seeds 45 46 --models ft_no_weights
& $py ml\training\make_tables.py
if ($LASTEXITCODE -eq 0) { "ALL DONE $(Get-Date)" } else { "make_tables FAILED" }
