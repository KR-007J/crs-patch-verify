FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    clang \
    llvm \
    git \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir pytest

WORKDIR /crs

COPY crs.yaml /crs/
COPY crs_patch_verify /crs/crs_patch_verify
COPY fixtures /crs/fixtures
COPY benchmarks /crs/benchmarks
COPY tests /crs/tests
COPY scripts /crs/scripts
COPY run.sh /crs/run.sh

RUN chmod +x /crs/run.sh /crs/scripts/fetch_targets.sh

ENV PYTHONPATH=/crs

ENTRYPOINT ["/crs/run.sh"]
CMD ["--self-test"]
