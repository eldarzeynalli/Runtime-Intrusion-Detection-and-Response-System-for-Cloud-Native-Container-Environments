#!/usr/bin/env python
"""
IDS Demo Runner — simple CLI to launch attack scenarios.
Run from project root:  python demo/runner.py
"""

import os
import sys
import subprocess

TESTS = [
    ("01_falco_sensitive_file.sh",  "Falco",  "Read Sensitive File",       "WARNING",   "LOG"),
    ("02_falco_new_binary.sh",      "Falco",  "Drop & Execute New Binary", "CRITICAL",  "ISOLATE"),
    ("03_falco_shell_spawn.sh",     "Falco",  "Shell Spawned in Container","WARNING",   "LOG"),
    ("04_falco_namespace_escape.sh","Falco",  "Container Escape (/proc)",  "EMERGENCY", "KILL"),
    ("05_ml_dos.sh",                "ML",     "DoS — SYN Flood (neptune)", "dos",       "ISOLATE"),
    ("06_ml_probe.sh",              "ML",     "Network Probe (portsweep)", "probe",     "LOG"),
    ("07_ml_r2l.sh",                "ML",     "Remote-to-Local (R2L)",     "r2l",       "KILL"),
    ("08_ml_u2r.sh",                "ML",     "Privilege Escalation (U2R)", "u2r",       "KILL"),
]

RED    = "\033[0;31m"
GREEN  = "\033[0;32m"
YELLOW = "\033[1;33m"
CYAN   = "\033[0;36m"
BOLD   = "\033[1m"
DIM    = "\033[2m"
NC     = "\033[0m"

RESPONSE_COLORS = {"KILL": RED, "ISOLATE": YELLOW, "LOG": GREEN}

# Windows: subprocess "bash" resolves to WSL, not Git Bash.
# Use Git Bash explicitly if available.
GIT_BASH = r"C:\Program Files\Git\bin\bash.exe"
BASH = GIT_BASH if os.path.isfile(GIT_BASH) else "bash"


def print_menu():
    print(f"\n{CYAN}{BOLD}{'=' * 56}{NC}")
    print(f"{CYAN}{BOLD}  IDS Demo Runner — Attack Scenario Launcher{NC}")
    print(f"{CYAN}{BOLD}{'=' * 56}{NC}\n")
    print(f"  {BOLD}#   Layer   Scenario                      Response{NC}")
    print(f"  {DIM}{'─' * 52}{NC}")
    for i, (_, layer, name, _, resp) in enumerate(TESTS, 1):
        rc = RESPONSE_COLORS.get(resp, NC)
        tag = f"[{layer:5s}]"
        print(f"  {BOLD}{i}{NC}   {tag}  {name:<30s} {rc}{resp}{NC}")
    print(f"\n  {BOLD}9{NC}   Run ALL (1-8 sequentially)")
    print(f"  {BOLD}0{NC}   Exit\n")


def run_test(index):
    script, layer, name, _, resp = TESTS[index]
    demo_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)))
    path = os.path.join(demo_dir, script)
    print(f"\n{CYAN}▶ Running: {name}{NC}\n")
    subprocess.run([BASH, path])


def main():
    while True:
        print_menu()
        try:
            choice = input(f"  {BOLD}Select test [0-9]: {NC}").strip()
        except (KeyboardInterrupt, EOFError):
            print(f"\n{GREEN}Bye.{NC}")
            break

        if choice == "0":
            print(f"\n{GREEN}Bye.{NC}")
            break
        elif choice == "9":
            for i in range(len(TESTS)):
                run_test(i)
            print(f"\n{GREEN}{BOLD}All 8 tests complete.{NC}")
        elif choice.isdigit() and 1 <= int(choice) <= 8:
            run_test(int(choice) - 1)
        else:
            print(f"\n{RED}Invalid choice. Enter 0-9.{NC}")


if __name__ == "__main__":
    main()
