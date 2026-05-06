FROM python:3.11-slim
WORKDIR /app
RUN pip install --no-cache-dir flask==3.0.3
COPY server.py .
EXPOSE 8080
CMD ["python", "-u", "server.py"]
