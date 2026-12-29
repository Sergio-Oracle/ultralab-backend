# Passerelle UltraLab (comptes, classes, salle de TP, LTI 1.3, xAPI). Contexte de construction : services/gateway
FROM python:3.12-slim
RUN useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin ultralab \
 && mkdir /data && chown ultralab /data
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY gateway.py classes.py rooms.py lti.py xapi.py ./
USER ultralab
ENV GATEWAY_HOST=0.0.0.0 GATEWAY_PORT=8090 GATEWAY_DB=/data/gateway.db GATEWAY_TRUST_PROXY=1 PYTHONUNBUFFERED=1
VOLUME /data
EXPOSE 8090
HEALTHCHECK --interval=30s --timeout=3s --retries=3 CMD python -c "import urllib.request as u,sys; sys.exit(0 if u.urlopen('http://127.0.0.1:8090/lti/jwks.json',timeout=2).status==200 else 1)" || exit 1
CMD ["python", "gateway.py"]
