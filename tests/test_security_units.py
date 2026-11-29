"""المستوى 2 — الوظائف الأمنية وحدةً وحدة (بناء من الصفر، تنظيف 2026-11-29).

كل مجموعة اختبارات هنا تستهدف وظيفة أمنية محددة داخل المحرك عبر دوالها
النقية، دون شبكة ودون تطبيق هدف:

  * كشف تسرب بيانات الاعتماد (SecretsScanner) — التصنيف، القناع،
    بوابات الصدق (سياق المصادقة، رفض العناصر المبدئية، قمع التداخل).
  * مطابقات الكشف المشفّرة (entity_normalize / echo_neutralize) —
    فك ترميز الكيانات ومعادلة صدى الحمولات قبل المقارنة التفاضلية.
  * سياق تنفيذ XSS (in_script_or_style) — الانعكاس داخل script/style
    ليس سياق تنفيذ قابل للثقة.
  * قواعد التخطيط (last_path_segment) — القناة ذاتية التسمية للمسارات.
  * خريطة الامتثال (compliance_for / compliance_summary) — لا تخمين:
    النوع المجهول يظهر «غير مخطط» بصدق، لا فئة مُلفّقة.

انضباط إضافي: أي مفتاح تجريبي يُبنى بدمج أجزاء نصية في وقت التشغيل حتى
لا يحتوي ملف الاختبار نفسه على نص له شكل سر حقيقي (نفس مبدأ تقليل
البيانات الذي يختبره).
"""
from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from burhan.compliance import compliance_for, compliance_summary  # noqa: E402
from burhan.core import Severity  # noqa: E402
from burhan.detect import (  # noqa: E402
    echo_neutralize,
    entity_normalize,
    in_script_or_style,
    last_path_segment,
)
from burhan.secrets import SecretsScanner, mask  # noqa: E402

# ---------------------------------------------------------------- مساعدات


def _ep(url: str = "http://127.0.0.1:8777/vuln/leak-config"):
    return SimpleNamespace(url=url, method="GET")


def _resp(body: str = "", headers: dict | None = None):
    return SimpleNamespace(
        body=body, headers=headers or {}, status=200, error="", request_id="req-t1",
    )


def _aws_demo_key() -> str:
    """مفتاح تعليمي بصيغة AWS الصحيحة (20 حرفاً) مبني من أجزاء."""
    return "AKIA" + "IOSFODNN7" + "EXAMPLE"


def _ghp_demo_token() -> str:
    return "ghp_" + "0123456789abcdefghij"


def _pk_header() -> str:
    return "-----BEGIN " + "RSA PRIVATE KEY-----"


# ------------------------------------------------- وظيفة: كشف تسرب الأسرار


def test_aws_key_detected_and_masked():
    key = _aws_demo_key()
    out = SecretsScanner().scan(_ep(), _resp(body=f'aws_key = "{key}"'))
    assert len(out) == 1
    f = out[0]
    assert f.type == "credential_exposure"
    assert f.severity is Severity.CRITICAL
    assert f.parameter == "aws_access_key"
    text = " ".join(e.detail for e in f.evidence)
    # انضباط تقليل البيانات: القيمة الخام لا تدخل الأدلة أبداً — القناع فقط
    assert key not in text
    assert "AKIA" in text and "(20 chars)" in text


def test_github_token_wins_over_generic_overlap():
    # مفتاح vendor محدد يتداخل مع نمط key=value العام -> تقرير واحد بالنوع المحدد
    body = f'config: api_key = "{_ghp_demo_token()}"'
    out = SecretsScanner().scan(_ep(), _resp(body=body))
    classes = [f.parameter for f in out]
    assert classes.count("github_token") == 1
    assert "generic_secret_assignment" not in classes


def test_auth_context_suppresses_jwt_class():
    # تطبيق يُصدر توكناته على مسار المصادقة = سلوك سليم لا تسرب
    body = "your token: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
    out = SecretsScanner().scan(_ep("http://127.0.0.1:8777/login"), _resp(body=body))
    assert all(f.parameter != "jwt_token" for f in out)


def test_placeholder_values_are_not_secrets():
    body = 'password = "xxxxxxxxxxxxxxxx" ; api_key = "${MY_KEY}"'
    out = SecretsScanner().scan(_ep(), _resp(body=body))
    assert out == []


def test_mask_is_deterministic_and_prefix_only():
    assert mask(_aws_demo_key()) == "AKIA…(20 chars)"
    assert mask("") == "…(0 chars)"


def test_private_key_in_headers_is_located():
    hdr = {"X-Debug": _pk_header()}
    out = SecretsScanner().scan(_ep(), _resp(body="", headers=hdr))
    assert [f.parameter for f in out] == ["private_key"]


# ------------------------------------- وظيفة: مطابقة المخرجات المشفّرة


def test_entity_normalize_decodes_hex_decimal_and_named():
    assert entity_normalize("root&#x3a;x&#58;0") == "root:x:0"
    assert entity_normalize("&amp;&lt;&gt;&quot;&apos;") == "&<>\"'"
    assert entity_normalize("plain body") == "plain body"          # خمول على النص الصافي


def test_echo_neutralize_strips_every_transformation():
    payload = "passwd"
    body = f"echo: {payload} / %70%61%73%73%77%64 / &#x70;asswd"
    v = echo_neutralize(body, payload)
    for form in (payload, "%70%61%73%73%77%64", "&#x70;asswd"):
        assert form not in v


def test_echo_neutralize_strips_last_char_variant():
    # التطبيق يقص آخر حرف قبل الصدى: 'passw' (ناقص d) يجب أن يُعادَل أيضاً
    assert echo_neutralize("x passw y", "passwd") == "x  y"


def test_in_script_or_style_bounds():
    body = '<p>hi</p><script>var s = "CANARY";</script><p>after</p>'
    inside = body.index("CANARY")
    outside = body.index("hi")
    assert in_script_or_style(body, inside) is True
    assert in_script_or_style(body, outside) is False
    # كتلة غير مغلقة قبل الموقع = ما زلنا داخلها
    assert in_script_or_style("<script>var x=1; CANARY", 18) is True


def test_last_path_segment_extracts_self_named_channel():
    assert last_path_segment("/x/BenchmarkTest00037?id=1") == "BenchmarkTest00037"
    assert last_path_segment("/a/b/") == "b"


# ----------------------------------------- وظيفة: خريطة الامتثال الصادقة


def test_compliance_for_known_and_unknown_types():
    row = compliance_for("sql_injection")
    assert row["mapped"] is True
    assert row["cwe"].startswith("CWE-")
    assert row["owasp_2021"].startswith("A0") and row["owasp_2025"].startswith("A0")

    unknown = compliance_for("not_a_real_detection_family")
    assert unknown["mapped"] is False
    assert unknown["cwe"] is None and unknown["owasp_2021"] is None


def test_compliance_summary_counts_by_category():
    summary = compliance_summary(
        [{"type": "sql_injection"}, {"type": "sql_injection"},
         {"type": "xss_reflected"}, {"type": "totally_unknown_type"}]
    )
    # في OWASP 2021 كل من sql_injection وxss_reflected تحت A03:2021 (الحقن)
    assert summary["owasp_2021"]["A03:2021"] == 3
    assert summary["cwe"]["CWE-89"] == 2   # sql_injection ×2
    assert summary["unmapped_types"] == 1
    assert sum(summary["cwe"].values()) == 3
