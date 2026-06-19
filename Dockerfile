# Use a lightweight Python base image
FROM python:3.10-slim

# Set the working directory
WORKDIR /app

# Install system dependencies (Zeek, Networking Tools, and Build Tools)
RUN apt-get update && apt-get install -y \
    zeek \
    iptables \
    iproute2 \
    procps \
    libpcap-dev \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

# Copy the requirements file first (for Docker caching)
COPY requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Copy the essential project files into the container
COPY auto_run.py enhanced_live_detection.py dashboard.py ./
COPY feature_extractor/ ./feature_extractor/
COPY zeek_integration/ ./zeek_integration/
COPY models/saved/ ./models/saved/
COPY utils/ ./utils/

# Create necessary empty directories
RUN mkdir -p alerts zeek-logs

# Expose Streamlit's default port
EXPOSE 8501

# Run the startup sequence
CMD ["python3", "auto_run.py"]
