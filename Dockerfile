FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS build

WORKDIR /build
COPY pyproject.toml README.md LICENSE ./
COPY dayi/ ./dayi/
RUN python -m pip wheel --no-cache-dir --no-deps --wheel-dir /wheels .

FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        binutils binwalk exiv2 libimage-exiftool-perl outguess \
        steghide stegseek tesseract-ocr zbar-tools \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 dayi \
    && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /tmp dayi

COPY --from=build /wheels /wheels
RUN python -m pip install --no-cache-dir --no-deps --no-index /wheels/*.whl \
    && rm -rf /wheels

ENV HOME=/tmp \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUTF8=1
WORKDIR /tmp
USER 10001:10001
ENTRYPOINT ["dayi"]
