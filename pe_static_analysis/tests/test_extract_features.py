"""extract_features.py 단위 테스트.

- shannon_entropy: 결과값이 알려진 경계값(0, 8)과 일치하는지 확인한다.
- check_pe_signature: 실제 PE 파일과 PE가 아닌 파일을 구분하는지 확인한다.
- analyze_file: 실제(정상) PE 파일 하나를 끝까지 분석해 스키마가 맞는지 확인한다.

테스트에 쓰인 benign_demo_w32.exe / benign_demo_w64.exe는 pip 생태계에서 널리 쓰이는
distlib 패키지의 launcher 스텁(w32.exe/w64.exe)을 그대로 복사한, 실행 파일 형식만
필요한 "정상" PE 샘플이다. 과제에서 배포하는 실제 6개 샘플이 아니라 이 스크립트의
동작을 검증하기 위한 자체 테스트용 샘플이므로, 과제 보고서에는 별도로 강사가 배포한
샘플을 분석한 결과를 작성해야 한다.
"""

import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from extract_features import (  # noqa: E402
    CSV_COLUMNS,
    SUSPICIOUS_APIS,
    analyze_file,
    check_pe_signature,
    shannon_entropy,
)

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"


def test_entropy_of_empty_data_is_zero():
    assert shannon_entropy(b"") == 0.0


def test_entropy_of_single_repeated_byte_is_zero():
    # 값이 하나뿐이면 등장 확률이 1이므로 -1*log2(1) = 0
    assert shannon_entropy(b"\x00" * 1000) == 0.0


def test_entropy_of_uniform_256_values_is_eight():
    # 0~255가 각각 정확히 한 번씩 등장 -> 완전 균등 분포 -> 엔트로피 최댓값 8
    data = bytes(range(256))
    entropy = shannon_entropy(data)
    assert math.isclose(entropy, 8.0, abs_tol=1e-9)


def test_entropy_of_two_symbols_equal_probability_is_one():
    # 두 값(0, 1)이 절반씩 등장 -> H = -(0.5*log2(0.5) + 0.5*log2(0.5)) = 1
    data = bytes([0, 1] * 500)
    entropy = shannon_entropy(data)
    assert math.isclose(entropy, 1.0, abs_tol=1e-9)


def test_check_pe_signature_rejects_non_pe(tmp_path):
    fake = tmp_path / "not_a_pe.txt"
    fake.write_text("hello, this is plain text")
    result = check_pe_signature(fake)
    assert result["is_pe"] is False
    assert result["bitness"] is None


def test_check_pe_signature_detects_32bit_and_64bit():
    result_32 = check_pe_signature(SAMPLES_DIR / "benign_demo_w32.exe")
    result_64 = check_pe_signature(SAMPLES_DIR / "benign_demo_w64.exe")

    assert result_32 == {"is_pe": True, "bitness": 32, "reason": "OK"}
    assert result_64 == {"is_pe": True, "bitness": 64, "reason": "OK"}


def test_analyze_file_produces_expected_schema_and_values():
    row = analyze_file(SAMPLES_DIR / "benign_demo_w32.exe")

    # CSV에 기록될 모든 열이 채워져 있는지 확인
    assert set(row.keys()) == set(CSV_COLUMNS)

    assert row["비트수"] == 32
    assert row["섹션수"] > 0
    assert 0.0 <= row["최대엔트로피"] <= 8.0
    assert row["고엔트로피섹션명"]  # 빈 문자열이 아니어야 함
    assert row["ImportDLL수"] >= 1

    # 매칭된 의심 API 문자열이 있다면 실제로 SUSPICIOUS_APIS 안에 있는 항목이어야 한다.
    if row["매칭된의심API"]:
        for api in row["매칭된의심API"].split(";"):
            assert api in SUSPICIOUS_APIS
