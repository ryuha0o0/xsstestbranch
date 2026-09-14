"""PE 정적 특징 추출기 (Static PE Feature Extractor)

과제: 생성형AI를 활용한 악성코드 분석 및 대응 과제_1

이 스크립트는 PE(Portable Executable) 파일을 실행하지 않고 바이트 수준에서만
분석하는 "정적 분석" 도구다. 아래 항목을 추출해 features.csv 한 줄로 기록한다.

    1) MZ/PE 시그니처 확인 및 32비트/64비트 판별
    2) 섹션별 이름 / 크기 / 엔트로피 (엔트로피는 라이브러리 없이 직접 계산)
    3) Import DLL 목록 / API 목록과 의심 API 목록 대조

경고: 악성코드로 의심되는 샘플은 반드시 격리된(네트워크 차단, 스냅샷 가능한)
환경에서 다뤄야 하며, 이 스크립트는 샘플을 절대 실행(os.system, subprocess 등)
하지 않는다. 오직 파일을 열어서 바이트를 "읽기만" 한다.
"""

from __future__ import annotations

import argparse
import csv
import math
from pathlib import Path

import pefile  # 섹션/Import 테이블처럼 구조가 복잡한 영역만 파싱에 사용 (엔트로피 계산에는 사용하지 않음)


# ---------------------------------------------------------------------------
# 0. 과제 명세에서 지정한 의심 API 10종
#    - 실제 악성코드가 아니어도 이 API들을 "정상적으로" 쓰는 프로그램은 많다.
#      (예: 압축 해제 프로그램의 VirtualAlloc, 설치 프로그램의 ShellExecuteA 등)
#      따라서 이 목록 하나만으로 악성 여부를 단정하면 안 되고, 다른 특징과
#      함께 "의심 지표"로만 취급해야 한다. (보고서의 오탐 논의에서 다시 다룸)
# ---------------------------------------------------------------------------
SUSPICIOUS_APIS = {
    "VirtualAlloc",        # 메모리 할당 → 언패킹/셸코드 적재에 자주 사용
    "VirtualProtect",      # 메모리 보호 속성 변경 → 언패킹 후 실행 권한 부여에 사용
    "WriteProcessMemory",  # 다른 프로세스 메모리에 쓰기 → 프로세스 인젝션의 핵심 API
    "CreateRemoteThread",  # 다른 프로세스에 스레드 생성 → 인젝션 후 코드 실행
    "LoadLibraryA",        # 런타임에 DLL 로드 → 지연 로딩/동적 API 해석(난독화)에 사용
    "GetProcAddress",      # 함수 주소를 런타임에 조회 → Import 테이블 은닉에 사용
    "RegSetValueExA",      # 레지스트리 값 기록 → 지속성(persistence) 확보에 사용
    "InternetOpenA",       # 네트워크 세션 시작 → C2 통신/추가 페이로드 다운로드에 사용
    "CryptEncrypt",        # 데이터 암호화 → 랜섬웨어의 파일 암호화, 통신 난독화에 사용
    "ShellExecuteA",       # 다른 프로그램/문서 실행 → 드로퍼가 후속 페이로드 실행 시 사용
}

# features.csv 열 순서 (과제 명세와 동일한 순서로 고정)
CSV_COLUMNS = [
    "파일명",
    "비트수",
    "섹션수",
    "최대엔트로피",
    "고엔트로피섹션명",
    "ImportDLL수",
    "의심API수",
    "매칭된의심API",
]


# ---------------------------------------------------------------------------
# 1. 섀넌 엔트로피 계산 — 라이브러리(numpy/scipy 등) 호출 없이 직접 구현
#    공식: H = -Σ p_i * log2(p_i),  p_i = (바이트 값 i의 등장 횟수) / (전체 길이)
#    값의 범위는 0(모든 바이트가 동일) ~ 8(256가지 값이 완전히 균등하게 분포).
#    일반적으로 컴파일된 코드/일반 텍스트는 4~6대, 암호화·압축(패킹)된 데이터는
#    7 이상으로 8에 가깝게 나타난다.
# ---------------------------------------------------------------------------
def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0

    # (1) 0~255 각 바이트 값이 몇 번 등장했는지 직접 집계한다.
    frequency = [0] * 256
    for byte_value in data:
        frequency[byte_value] += 1

    total_length = len(data)
    entropy = 0.0

    # (2) 등장 횟수를 확률로 바꾸고 -p*log2(p)를 누적한다.
    #     count가 0인 값은 로그가 정의되지 않으므로(log2(0)) 건너뛴다.
    for count in frequency:
        if count == 0:
            continue
        probability = count / total_length
        entropy -= probability * math.log2(probability)

    return entropy


# ---------------------------------------------------------------------------
# 2. MZ/PE 시그니처 확인과 32/64비트 판별
#    pefile에 맡기지 않고, DOS 헤더 -> PE 헤더 -> Optional Header 순서로
#    원시 바이트를 직접 읽어 확인한다. (과제에서 명시적으로 요구한 절차)
#
#    파일 레이아웃:
#      offset 0x00        : "MZ" (DOS 헤더 시그니처, 2바이트)
#      offset 0x3C        : e_lfanew, PE 헤더가 시작하는 파일 오프셋(4바이트, LE)
#      offset e_lfanew    : "PE\x00\x00" (PE 헤더 시그니처, 4바이트)
#      offset e_lfanew+4  : COFF File Header (20바이트)
#      offset e_lfanew+24 : Optional Header 시작, 첫 2바이트가 Magic
#                            0x010B -> PE32  (32비트)
#                            0x020B -> PE32+ (64비트)
# ---------------------------------------------------------------------------
def check_pe_signature(file_path: Path) -> dict:
    with open(file_path, "rb") as f:
        dos_header = f.read(0x40)
        if len(dos_header) < 0x40 or dos_header[0:2] != b"MZ":
            return {"is_pe": False, "bitness": None, "reason": "MZ 시그니처 없음 (PE 파일 아님)"}

        e_lfanew = int.from_bytes(dos_header[0x3C:0x40], byteorder="little")

        f.seek(e_lfanew)
        pe_signature = f.read(4)
        if pe_signature != b"PE\x00\x00":
            return {"is_pe": False, "bitness": None, "reason": "PE 시그니처 없음 (MZ만 있는 DOS 실행파일 등)"}

        # COFF File Header(20바이트)를 건너뛰고 Optional Header의 Magic(2바이트)을 읽는다.
        f.seek(e_lfanew + 4 + 20)
        magic_bytes = f.read(2)
        magic = int.from_bytes(magic_bytes, byteorder="little") if len(magic_bytes) == 2 else 0

        if magic == 0x010B:
            bitness = 32
        elif magic == 0x020B:
            bitness = 64
        else:
            bitness = None  # 알 수 없는 Optional Header 형식 (ROM 이미지 등 드문 경우)

        return {"is_pe": True, "bitness": bitness, "reason": "OK"}


# ---------------------------------------------------------------------------
# 3. 섹션 파싱: 이름 / 크기 / 엔트로피
#    섹션 구조 자체(개수, 오프셋, 크기 필드 위치)는 pefile로 파싱하되,
#    엔트로피 "값"은 반드시 위에서 만든 shannon_entropy()로 직접 계산한다.
# ---------------------------------------------------------------------------
def extract_sections(pe: "pefile.PE") -> list[dict]:
    sections = []
    for section in pe.sections:
        # 섹션 이름은 8바이트 고정 길이이며 남는 자리는 NULL(0x00)로 채워져 있다.
        name = section.Name.decode(errors="replace").rstrip("\x00") or "(이름없음)"
        raw_data = section.get_data()  # 디스크상의 실제 섹션 바이트 (SizeOfRawData만큼)
        sections.append(
            {
                "name": name,
                "size": section.SizeOfRawData,
                "entropy": shannon_entropy(raw_data),
            }
        )
    return sections


# ---------------------------------------------------------------------------
# 4. Import 파싱: DLL 목록 / API 목록 / 의심 API 대조
#    패킹된 샘플은 Import 테이블이 비어 있거나 1~2개 DLL만 보이는 경우가 많다.
#    (실제 API는 런타임에 GetProcAddress로 동적으로 찾기 때문)
#    이런 경우 ImportDLL수/의심API수가 0으로 낮게 나오는데, "낮다"는 사실 자체가
#    패킹/난독화 의심 지표이므로 그대로 기록한다 (0을 임의로 보정하지 않는다).
# ---------------------------------------------------------------------------
def extract_imports(pe: "pefile.PE") -> dict:
    dll_names: list[str] = []
    api_names: list[str] = []

    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll_name = entry.dll.decode(errors="replace") if entry.dll else "(알수없음)"
            dll_names.append(dll_name)
            for imp in entry.imports:
                if imp.name:  # 이름으로 import (일반적인 경우)
                    api_names.append(imp.name.decode(errors="replace"))
                # imp.name이 None이면 ordinal(번호)로만 import된 것 → 이름 비교 대상에서 제외

    matched_suspicious = sorted(set(api_names) & SUSPICIOUS_APIS)

    return {
        "dll_names": dll_names,
        "api_names": api_names,
        "matched_suspicious": matched_suspicious,
    }


# ---------------------------------------------------------------------------
# 5. 파일 하나를 분석해서 features.csv 한 행(dict)으로 만든다.
# ---------------------------------------------------------------------------
def analyze_file(file_path: Path) -> dict:
    sig_info = check_pe_signature(file_path)

    if not sig_info["is_pe"]:
        # PE가 아닌 파일이 샘플 폴더에 섞여 있어도 스크립트가 죽지 않고
        # 사유를 기록한 채 다음 파일로 넘어가도록 한다.
        return {
            "파일명": file_path.name,
            "비트수": "N/A",
            "섹션수": 0,
            "최대엔트로피": 0.0,
            "고엔트로피섹션명": sig_info["reason"],
            "ImportDLL수": 0,
            "의심API수": 0,
            "매칭된의심API": "",
        }

    # fast_load=True: Import 등 데이터 디렉터리를 자동 전체 파싱하지 않고
    # 아래에서 IMPORT 디렉터리만 명시적으로 파싱한다 (불필요한 파싱/실행 위험 최소화).
    pe = pefile.PE(str(file_path), fast_load=True)
    try:
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
        )

        sections = extract_sections(pe)
        imports = extract_imports(pe)
    finally:
        pe.close()

    if sections:
        top_section = max(sections, key=lambda s: s["entropy"])
        max_entropy = top_section["entropy"]
        max_entropy_name = top_section["name"]
    else:
        max_entropy = 0.0
        max_entropy_name = "(섹션없음)"

    return {
        "파일명": file_path.name,
        "비트수": sig_info["bitness"] if sig_info["bitness"] else "알수없음",
        "섹션수": len(sections),
        "최대엔트로피": round(max_entropy, 4),
        "고엔트로피섹션명": max_entropy_name,
        "ImportDLL수": len(set(imports["dll_names"])),
        "의심API수": len(imports["matched_suspicious"]),
        "매칭된의심API": ";".join(imports["matched_suspicious"]),
    }


# ---------------------------------------------------------------------------
# 6. 디렉터리 단위 분석 + CSV 저장 + CLI
# ---------------------------------------------------------------------------
def analyze_directory(sample_dir: Path) -> list[dict]:
    rows = []
    for file_path in sorted(sample_dir.iterdir()):
        if not file_path.is_file():
            continue
        try:
            rows.append(analyze_file(file_path))
        except Exception as exc:  # pefile 파싱 실패(손상/변형된 헤더 등)도 결과에 남긴다.
            rows.append(
                {
                    "파일명": file_path.name,
                    "비트수": "ERROR",
                    "섹션수": 0,
                    "최대엔트로피": 0.0,
                    "고엔트로피섹션명": f"파싱 실패: {exc}",
                    "ImportDLL수": 0,
                    "의심API수": 0,
                    "매칭된의심API": "",
                }
            )
    return rows


def write_csv(rows: list[dict], output_path: Path) -> None:
    # utf-8-sig: 엑셀에서 한글 열 이름이 깨지지 않도록 BOM을 포함해 저장한다.
    with open(output_path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="PE 정적 특징 추출기 — 샘플을 실행하지 않고 정적 분석만 수행한다."
    )
    parser.add_argument("sample_dir", type=Path, help="분석할 PE 샘플들이 들어있는 디렉터리")
    parser.add_argument(
        "-o", "--output", type=Path, default=Path("features.csv"), help="결과 CSV 저장 경로"
    )
    args = parser.parse_args()

    rows = analyze_directory(args.sample_dir)
    write_csv(rows, args.output)
    print(f"[+] {len(rows)}개 파일 분석 완료 -> {args.output}")


if __name__ == "__main__":
    main()
