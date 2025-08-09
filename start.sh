#!/bin/bash

# OAuth Test Provider Startup Script

echo "🚀 Starting OAuth Test Provider..."

# Check if virtual environment exists
if [ ! -d "venv" ]; then
    echo "📦 Creating virtual environment..."
    python3 -m venv venv
fi

# Activate virtual environment
echo "🔧 Activating virtual environment..."
source venv/bin/activate

# Install dependencies
echo "📥 Installing dependencies..."
pip install -r requirements.txt

# Create .env file if it doesn't exist
if [ ! -f ".env" ]; then
    echo "⚙️ Creating .env file..."
    cp env.example .env
    echo "✏️ Please edit .env file with your preferred settings"
fi

# Start the server
echo "🌟 Starting OAuth Provider server..."
echo "🌐 Server will be available at: http://localhost:8000"
echo "👤 Test credentials - Username: testuser, Password: testpassword"
echo "🔑 Client ID: test_client_id, Client Secret: test_client_secret"
echo ""
python main.py
