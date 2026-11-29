"""المستوى 3 — الفحص الشامل ضد التطبيق الضعيف المُصرَّح به (بناء من الصفر، تنظيف 2026-11-29).

الهدف المُصرَّح به هو fixtures/vulnapp.py: تطبيق تدريبي ضعيف يملكه هذا
المستودع ويعمل على 127.0.0.1 — لا فحص أي جهة خارجية.

  1. `benchmark` — الحملة الكاملة (زحف + مصادقة demo/demo123 + حسابات
     الصلاحيات + OAST + منطق الأعمال) ضد نسخة جديدة من التطبيق يطلقها
     الأمر بنفسه، ثم بوابة الانحدار الحتمية: TP=38 / FP=0 / FN=0 وF1=1.0.
  2. `scan` + `--db` — فحص حقيقي يُسجَّل في مخزن SQLite، ثم تصدير تقارير
     json/sarif من المخزن، وقسم audit الموقّع (ميركل + Ed25519) موجود.
"""
from __future__ import annotations

import base64
import json
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run_cli(*args: str, timeout: float = 1800) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "burhan.cli", *args],
        cwd=ROOT, capture_output=True, text=True, timeout=timeout,
    )


# ---------------------------------------------------------------- الأداة


class Vulnapp:
    """تطبيق التدريب الضعيف: إطلاقه على منفذ محلي وانتظار جاهزيته."""

    def __init__(self, port: int = 8777):
        self.port = port
        self.proc: subprocess.Popen | None = None

    def __enter__(self) -> "Vulnapp":
        self.proc = subprocess.Popen(
            [sys.executable, str(ROOT / "fixtures" / "vulnapp.py")],
            cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        deadline = time.time() + 30
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError("vulnapp خرج قبل الجاهزية")
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.5):
                    return self
            except OSError:
                time.sleep(0.2)
        raise RuntimeError("vulnapp لم يصبح جاهزاً خلال 30 ثانية")

    def __exit__(self, *exc) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=10)


# ---------------------------------------------------- 1) بوابة الانحدار


def test_benchmark_perfect_confusion_matrix_on_vulnapp(tmp_path):
    out = tmp_path / "benchmark.json"
    r = run_cli("benchmark", "--out", str(out))
    assert r.returncode == 0, "فشل الحملة:\n" + r.stdout[-2000:] + r.stderr[-800:]

    b = json.loads(out.read_text("utf-8"))
    c = b["confusion"]
    # السجل الحتمي المثبت (38 حالة إيجابية في أرض الحقيقة، صفر إنذارات خاطئة)
    assert c["TP"] == 38, f"TP تراجع: {c}"
    assert c["FP"] == 0, f"FP تراجع (إنذار خاطئ): {c}"
    assert c["FN"] == 0, f"FN تراجع (ثغرة فاتت): {c}"
    assert b["f1"] == 1.0, f"F1 تراجع: {b['f1']}"

    cells = {d["cell"] for d in b["details"]}
    assert cells == {"TP", "TN"}, "خلايا خارج TP/TN موجودة"
    assert b["stats"]["requests"] > 500, "حملة غير واقعية الطلب"
    assert b["ground_truth_sha256"], "أرض الحقيقة غير مُوثقة في المخرجات"


# ------------------------------------- 2) فحص حقيقي + مخزن + تقارير + توقيع


def test_scan_persists_store_exports_reports_and_signs(tmp_path):
    scan_out = tmp_path / "scan.json"
    db = tmp_path / "store.db"
    gate = tmp_path / "owner-gate.json"

    # بوابة ملكية الهدف (r19-2): كل فحص على هدف خاص يتطلب مالكاً مُعرَّفاً —
    # ننشئ بوابة في مسار مؤقت ونفحص بتفويضها (كلمة المرور للتطبيق التدريبي فقط)
    r0 = run_cli("owner", "init", "--store", str(gate), "--password", "vulnapp-test-owner")
    assert r0.returncode == 0, "إنشاء بوابة المالك فشل:\n" + r0.stderr[-500:]

    with Vulnapp():
        r = run_cli(
            "scan", "http://127.0.0.1:8777", "--allow-private",
            "--max-pages", "12", "--out", str(scan_out), "--db", str(db),
            "--owner-gate", str(gate), "--owner-password", "vulnapp-test-owner",
        )
    assert r.returncode == 0, "الفحص فشل:\n" + r.stdout[-2000:] + r.stderr[-800:]

    res = json.loads(scan_out.read_text("utf-8"))
    assert res["run_id"], "لا معرف تشغيلة"
    assert res["findings"], "لا نتائج مسجلة"
    assert res["stats"]["requests"] > 5
    for f in res["findings"]:
        assert f["type"] and f["url"] and f["risk"] >= 0

    # قسم audit الموقّع فوق جذر ميركل للنتائج
    audit = res["audit"]
    assert audit["algorithm"] == "sha256-merkle-dup-last-on-odd"
    assert audit["findings_count"] == len(res["findings"])
    assert len(audit["merkle_root"]) >= 32
    assert base64.b64decode(audit["signature_b64"]), "توقيع فارغ"
    assert base64.b64decode(audit["public_key_b64"]), "مفتاح عام فارغ"

    # المخزن يُصدِّر تقارير حقيقية بصيغتين
    rid = res["run_id"]
    for fmt in ("json", "sarif"):
        rep = tmp_path / f"report.{fmt}"
        r2 = run_cli("report", "--db", str(db), "--run-id", rid,
                     "--format", fmt, "--out", str(rep))
        assert r2.returncode == 0, f"تصدير {fmt} فشل: {r2.stderr[-500:]}"
        assert rep.stat().st_size > 0
    sarif = json.loads((tmp_path / "report.sarif").read_text("utf-8"))
    assert sarif.get("runs"), "SARIF بلا runs"
