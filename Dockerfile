FROM python:3.12-alpine
WORKDIR /app
COPY cmcc_multi.py ./
COPY qinglong/ ./qinglong/
RUN adduser -D -u 10001 cmcc && mkdir -p /data && chown cmcc:cmcc /data
USER cmcc
ENV CMCC_MULTI_HOME=/data PYTHONUNBUFFERED=1
VOLUME ["/data"]
ENTRYPOINT ["python3", "cmcc_multi.py"]
CMD ["--help"]
