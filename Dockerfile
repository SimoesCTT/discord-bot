FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
 && useradd --system --home /app botuser
COPY bot.py simoesctt_logic.py ./
RUN mkdir -p /app/data && chown -R botuser /app
USER botuser
ENV DATA_DIR=/app/data
EXPOSE 8080
CMD ["python3", "bot.py"]
