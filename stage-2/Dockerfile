FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DATA_DIR=/data PORT=8080
WORKDIR /app
COPY app.py ./
COPY exposure_service ./exposure_service
RUN mkdir -p /data
VOLUME ["/data"]
EXPOSE 8080
CMD ["python", "app.py"]
