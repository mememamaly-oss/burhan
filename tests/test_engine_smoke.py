"""المستوى 1 — اختبار تشغيل المحرك (بناء من الصفر، تنظيف 2026-11-29).

العقد المُختبَر: واجهة CLI للمحرك تعمل فعلاً على نسخة نظيفة من المستودع:
  1. `--help` يعرض الأوامر الأساسية (scan / benchmark / doctor / compliance).
  2. `doctor` يمرّ بكل فحوصاته وينتهي برمز خروج 0.
  3. `compliance --json` يُخرج سجل خرائط OWASP/CWE/PCI صالحاً، ويغطي
     كل نوع نتيجة موجود في أرض الحقيقة (benchmarks/ground_truth.json).

هذه الوحدة لا تحتاج شبكة ولا متصفح: هي عقد الإقلاع نفسه.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run_cli(*args: str, timeout: float = 300) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "burhan.cli", *args],
        cwd=ROOT, capture_output=True, text=True, timeout=timeout,
    )


def test_cli_help_lists_core_commands():
    r = run_cli("--help")
    assert r.returncode == 0, r.stderr
    for cmd in ("scan", "benchmark", "doctor", "compliance", "report"):
        assert cmd in r.stdout, f"الأمر {cmd} غير موجود في --help"


def test_doctor_passes_and_exits_zero():
    r = run_cli("doctor", timeout=600)
    assert r.returncode == 0, "doctor فشل:\n" + r.stdout[-1500:] + r.stderr[-800:]
    assert r.stdout.strip(), "doctor لم يطبع شيئاً"


def test_compliance_registry_valid_and_covers_ground_truth():
    r = run_cli("compliance", "--json")
    assert r.returncode == 0, r.stderr
    data = json.loads(r.stdout)
    assert data["generated_by"] == "burhan.compliance"
    assert data["pci_dss"]["requirement"] == "6.4.2"
    types = data["types"]
    assert len(types) >= 40, "سجل الامتثال أصغر من المتوقع"

    # تناظر مع أرض الحقيقة: كل نوع يكتشفه المحرك على التطبيق الضعيف
    # يجب أن يحمل خريطة امتثال كاملة (CWE + OWASP 2021/2025 + PCI).
    gt = json.loads((ROOT / "benchmarks" / "ground_truth.json").read_text("utf-8"))
    for g in gt["ground_truth"]:
        entry = types.get(g["type"])
        assert entry is not None, f"نوع بدون خريطة امتثال: {g['type']}"
        assert entry["mapped"] is True, f"خريطة غير مكتملة: {g['type']}"
        assert entry["cwe"].startswith("CWE-")
        assert entry["owasp_2021"] and entry["owasp_2025"]
        assert entry["pci_dss"] == "6.4.2"
