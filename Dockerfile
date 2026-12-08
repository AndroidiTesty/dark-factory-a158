FROM python:3.12-slim
WORKDIR /app
COPY app.py netprobe.py healthprobe.py ./
# Kroky RUN bezi bez site (docker build --network=none): zapiseme, co videly.
RUN python netprobe.py > /app/build_net.txt; true
ENV PORT=8080
CMD ["python", "app.py"]
