#!/usr/bin/env python3
"""Tiny dependency-free test runner.

The test suite is written in plain pytest style (function-based,
bare `assert`) so it runs under real pytest in normal development.
This script exists only for environments where pytest itself can't
be installed (e.g. an offline sandbox) - it discovers test_*.py
files under tests/, imports them, and calls every test_* function.
"""
from __future__ import annotations

import importlib
import sys
import traceback
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent / "tests"


def main() -> int:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    passed, failed, skipped = 0, 0, 0
    failures = []

    for path in sorted(TESTS_DIR.glob("test_*.py")):
        module_name = f"tests.{path.stem}"
        try:
            module = importlib.import_module(module_name)
        except Exception as e:
            print(f"IMPORT ERROR: {module_name}: {e}")
            traceback.print_exc()
            failed += 1
            continue

        test_funcs = [getattr(module, name) for name in dir(module)
                      if name.startswith("test_") and callable(getattr(module, name))]

        for func in test_funcs:
            full_name = f"{module_name}.{func.__name__}"
            try:
                func()
                print(f"PASS  {full_name}")
                passed += 1
            except AssertionError as e:
                print(f"FAIL  {full_name}: {e}")
                failures.append((full_name, traceback.format_exc()))
                failed += 1
            except Exception as e:
                print(f"ERROR {full_name}: {e}")
                failures.append((full_name, traceback.format_exc()))
                failed += 1

    print("\n" + "=" * 60)
    print(f"{passed} passed, {failed} failed, {skipped} skipped")
    if failures:
        print("\n--- Failure details ---")
        for name, tb in failures:
            print(f"\n{name}\n{tb}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
