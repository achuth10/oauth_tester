#!/usr/bin/env python3
"""
Simple test script to verify OAuth provider functionality
"""

import requests
import base64
import hashlib
import secrets
from urllib.parse import urlencode, parse_qs, urlparse

BASE_URL = "http://localhost:8000"
CLIENT_ID = "test_client_id"
CLIENT_SECRET = "test_client_secret"
REDIRECT_URI = "http://localhost:3000/auth/callback"


def generate_pkce():
    """Generate PKCE code verifier and challenge"""
    code_verifier = (
        base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
    )
    code_challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode()).digest())
        .decode()
        .rstrip("=")
    )
    return code_verifier, code_challenge


def test_discovery():
    """Test OpenID Connect discovery endpoint"""
    print("🔍 Testing discovery endpoint...")
    response = requests.get(f"{BASE_URL}/oauth/.well-known/openid_configuration")
    if response.status_code == 200:
        print("✅ Discovery endpoint working")
        config = response.json()
        print(f"   Issuer: {config.get('issuer')}")
        print(f"   Authorization endpoint: {config.get('authorization_endpoint')}")
        print(f"   Token endpoint: {config.get('token_endpoint')}")
        return True
    else:
        print(f"❌ Discovery endpoint failed: {response.status_code}")
        return False


def test_authorization_url():
    """Test authorization URL generation"""
    print("\n🔗 Testing authorization URL...")

    # Generate PKCE
    code_verifier, code_challenge = generate_pkce()
    state = secrets.token_urlsafe(16)

    auth_params = {
        "response_type": "code",
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "scope": "openid profile email",
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    }

    auth_url = f"{BASE_URL}/oauth/authorize?{urlencode(auth_params)}"
    print("✅ Authorization URL generated:")
    print(f"   {auth_url}")
    print(f"   Code verifier: {code_verifier}")
    print(f"   State: {state}")

    return auth_url, code_verifier, state


def test_health():
    """Test health endpoint"""
    print("\n🏥 Testing health endpoint...")
    try:
        response = requests.get(f"{BASE_URL}/health")
        if response.status_code == 200:
            print("✅ Health endpoint working")
            print(f"   Response: {response.json()}")
            return True
        else:
            print(f"❌ Health endpoint failed: {response.status_code}")
            return False
    except requests.exceptions.ConnectionError:
        print("❌ Cannot connect to server. Is it running?")
        return False


def main():
    print("🚀 OAuth Provider Test Suite")
    print("=" * 40)

    # Test health first
    if not test_health():
        print("\n❌ Server is not running. Please start it with:")
        print("   python main.py")
        print("   or")
        print("   ./start.sh")
        return

    # Test discovery
    test_discovery()

    # Test authorization URL
    auth_url, code_verifier, state = test_authorization_url()

    print("\n📋 Manual Testing Instructions:")
    print("1. Open the authorization URL in a browser")
    print("2. Login with: username=testuser, password=testpassword")
    print("3. Approve the consent screen")
    print("4. You'll be redirected to the callback URL with an authorization code")
    print("5. Use the code to exchange for tokens")

    print("\n🔧 For Clerk Integration:")
    print("1. Use the following configuration in Clerk:")
    print(f"   Authorization URL: {BASE_URL}/oauth/authorize")
    print(f"   Token URL: {BASE_URL}/oauth/token")
    print(f"   UserInfo URL: {BASE_URL}/oauth/userinfo")
    print(f"   Client ID: {CLIENT_ID}")
    print(f"   Client Secret: {CLIENT_SECRET}")
    print("   Scopes: openid profile email")

    print("\n✨ All tests completed!")


if __name__ == "__main__":
    main()
