"""파일 입력 (Document I/O) — 한국 공공 부문 문서 포맷 텍스트 추출.

지원 포맷 (모두 표준 라이브러리만 사용):
- ``.txt``, ``.md`` — plain text (UTF-8 / cp949 자동 감지)
- ``.hwpx``        — HWPX (한컴 OWPML, KS X 6101)
- ``.docx``        — Microsoft Word OOXML (``.docm``/``.dotx`` 포함)
- ``.xlsx``        — Microsoft Excel OOXML (``.xlsm``/``.xltx`` 포함, 텍스트 셀)
- ``.pptx``        — Microsoft PowerPoint OOXML (``.pptm``/``.potx`` 포함,
                     슬라이드 본문 + 발표자 노트)
- ``.csv``, ``.tsv`` — 표 형식 (헤더 + 행 단위)

- ``.doc``/``.xls``/``.ppt`` — 구형 오피스 (OLE 복합문서, ``olefile`` 필요)
- ``.zip``/``.egg``/``.jar``/``.alz`` — 압축 (1단계 재귀, 폭탄 방어)
- ``.eml``/``.msg`` — 로컬 저장 메일 (본문 + 수신자 + 첨부)
- ``.json``/``.xml``/``.sql``/``.dump``/``.bak`` — 구조화 텍스트·DB 덤프
  (스트리밍, 바이너리 판별)

PDF (pdfplumber/pypdf) 와 OLE 계열 (olefile) 은 ``pip install ko-pii[file]``
설치 시 dispatcher 가 자동 라우팅해 지원한다.

사용:
    from ko_pii.io_ import read_text
    text = read_text("input.hwpx")
"""
from ko_pii.io_.dispatcher import read_text, read_records, SUPPORTED_EXTENSIONS
from ko_pii.io_.bounded import (
    BoundedDocument,
    BoundedReadError,
    DEFAULT_BOUNDED_EXTENSIONS,
    FileReadPolicy,
    read_text_bounded,
)

__all__ = [
    "read_text",
    "read_records",
    "SUPPORTED_EXTENSIONS",
    "BoundedDocument",
    "BoundedReadError",
    "DEFAULT_BOUNDED_EXTENSIONS",
    "FileReadPolicy",
    "read_text_bounded",
]
