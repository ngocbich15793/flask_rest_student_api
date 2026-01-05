FROM python:3.12-slim

# Không tạo file .pyc, log ra stdout
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

# Cài dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy source code
COPY . .

# Mở port
EXPOSE 5000

# Chạy app
CMD ["python", "run.py"]
