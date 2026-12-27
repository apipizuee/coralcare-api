FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    UPLOAD_DIR=/tmp/coralcare/uploads \
    CODE_LOG=/tmp/coralcare/codes.log \
    MODEL_PATH=/app/model/coralcare_mobilenetv2_groupsplit.tflite \
    IMAGE_DB=1 \
    TRUSTED_PROXIES=1 \
    PORT=10000

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN mkdir -p /tmp/coralcare

EXPOSE 10000
# one worker = one copy of the model in memory (fits the 512 MB free plan)
CMD gunicorn --workers 1 --threads 4 --timeout 120 --bind 0.0.0.0:${PORT} wsgi:app
