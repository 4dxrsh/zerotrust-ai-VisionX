# Kavach broker container (judging contract: docs/broker-contract.md section 8).
#   docker build -t kavach .
#   docker run --rm -p 8200:8200 \
#     -e SENTINEL_BROKER_TOKEN=<broker token> \
#     -e SENTINEL_UPSTREAM_URL=http://<tool server>:8100/mcp \
#     -e SENTINEL_APPROVER_URL=http://<tool server>:8102/approve \
#     -e SENTINEL_CATALOG_DIR=/catalog -v <catalog dir>:/catalog:ro \
#     -v <audit dir>:/audit \
#     kavach
# CPU only, no network access needed at run time, no model weights. Audit log: /audit/audit.jsonl (+ .head).
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
RUN uv sync --frozen --no-dev
COPY kavach ./kavach
COPY policy ./policy
ENV BROKER_MODULE=kavach.policy \
    KAVACH_POLICY=/app/policy/kavach.yaml \
    KAVACH_AUDIT_PATH=/audit/audit.jsonl \
    SENTINEL_BROKER_HOST=0.0.0.0 \
    SENTINEL_BROKER_PORT=8200 \
    SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
    SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve
RUN mkdir -p /audit
VOLUME ["/audit"]
EXPOSE 8200
CMD ["sh", "-c", "exec uv run --no-sync sentinel broker --module \"$BROKER_MODULE\""]
