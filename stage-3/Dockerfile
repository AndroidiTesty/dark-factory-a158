# Standard library only: nothing is fetched at build or run time beyond the base image.
FROM python:3.12-slim
WORKDIR /app
COPY rules.py state.py journal.py planner.py service.py dashboard.py app.py ./
ENV PORT=8080 \
    EXPOSURE_DATA_DIR=/data \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1
VOLUME ["/data"]
EXPOSE 8080
CMD ["python", "app.py"]
